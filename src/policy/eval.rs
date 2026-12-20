//! Policy evaluation: key revocation/allowlist precedence, path and method
//! checks, and request-header override detection.

use http::HeaderMap;
use subtle::ConstantTimeEq;

use super::{AuthzDenial, DeploymentMode, Identity, Policy, OVERRIDE_HEADERS, OVERRIDE_PREFIX};

impl Policy {
    /// True when `path` is exactly one of the configured forwardable paths.
    pub fn is_path_allowed(&self, path: &str) -> bool {
        self.allowed_paths.iter().any(|allowed| allowed == path)
    }

    /// Constant-time membership check of a hex-encoded public-key fingerprint.
    /// The fingerprint itself is public data; constant-time comparison keeps
    /// the check uniform and cheap.
    pub fn is_revoked(&self, fingerprint_sha3: &str) -> bool {
        let Some(candidate) = candidate_fingerprint(fingerprint_sha3) else {
            return false;
        };
        self.contains_fingerprint(&self.revoked_key_sha3, &candidate)
    }

    /// Revocation takes precedence. The trusted set is `allowed_key_sha3`
    /// plus every `[[identity]]` key.
    ///
    /// An empty trusted set accepts any non-revoked key only in development
    /// mode. In secure mode it is a startup error (see `validate`); reaching
    /// here with one anyway denies.
    pub fn is_key_allowed(&self, fingerprint_sha3: &str) -> bool {
        // A malformed fingerprint is never allowed, including under an open
        // development allowlist: it cannot be checked against revocation.
        let Some(candidate) = candidate_fingerprint(fingerprint_sha3) else {
            return false;
        };
        if self.contains_fingerprint(&self.revoked_key_sha3, &candidate) {
            return false;
        }
        if self.allowed_key_sha3.is_empty() && self.identities.is_empty() {
            return self.deployment_mode == DeploymentMode::Development;
        }
        self.contains_fingerprint(&self.allowed_key_sha3, &candidate)
            || self.identity_for(fingerprint_sha3).is_some()
    }

    /// The `[[identity]]` bound to this fingerprint, if any.
    pub fn identity_for(&self, fingerprint_sha3: &str) -> Option<&Identity> {
        let candidate = candidate_fingerprint(fingerprint_sha3)?;
        self.identities
            .iter()
            .find(|identity| identity.key_sha3.as_bytes().ct_eq(&candidate).unwrap_u8() == 1)
    }

    /// Default-deny authorization of one parsed request.
    ///
    /// `fingerprint` is the verified signer (`None` only when `require_ml_dsa`
    /// is off, which secure mode forbids). The method must be in the global
    /// `allowed_methods` and, if the signer has an identity with its own list,
    /// in that list too. For `tools/call` the tool must be in the identity's
    /// `allowed_tools`, else the global `allowed_tools`; with neither set it is
    /// denied in secure mode and allowed in development mode.
    ///
    /// Returns the identity name for the audit log on success.
    pub fn authorize(
        &self,
        fingerprint: Option<&str>,
        method: &str,
        tool: Option<&str>,
    ) -> Result<Option<String>, AuthzDenial> {
        let identity = fingerprint.and_then(|fp| self.identity_for(fp));
        let name = identity.map(|i| i.name.clone());
        let method_denied = || AuthzDenial::Method {
            method: method.to_string(),
            identity: name.clone(),
        };
        if !self.allowed_methods_set.contains(method) {
            return Err(method_denied());
        }
        if let Some(methods) = identity.and_then(|i| i.allowed_methods.as_ref()) {
            if !methods.iter().any(|m| m == method) {
                return Err(method_denied());
            }
        }
        if method == "tools/call" {
            let tool_denied = |tool: &str| AuthzDenial::Tool {
                tool: tool.to_string(),
                identity: name.clone(),
            };
            let Some(tool) = tool else {
                return Err(tool_denied(""));
            };
            let list = identity
                .and_then(|i| i.allowed_tools.as_ref())
                .or(self.allowed_tools.as_ref());
            let allowed = match list {
                Some(list) => list.iter().any(|t| t == tool),
                None => self.deployment_mode == DeploymentMode::Development,
            };
            if !allowed {
                return Err(tool_denied(tool));
            }
        }
        Ok(name)
    }

    fn contains_fingerprint(&self, list: &[String], candidate: &[u8]) -> bool {
        let mut found = 0u8;
        for entry in list {
            found |= u8::from(entry.as_bytes().ct_eq(candidate).unwrap_u8() == 1);
        }
        found == 1
    }
}

fn candidate_fingerprint(fingerprint_sha3: &str) -> Option<Vec<u8>> {
    let candidate = fingerprint_sha3.trim().to_ascii_lowercase();
    if candidate.len() != 64 || !candidate.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(candidate.into_bytes())
}

/// True when a header name is a policy-override attempt.
pub fn is_override_header(name: &str) -> bool {
    OVERRIDE_HEADERS.contains(&name) || name.starts_with(OVERRIDE_PREFIX)
}

/// Return the name of the first policy-override header found, if any.
///
/// `HeaderMap` normalizes names to lowercase, so a straight string scan is
/// sufficient and case-insensitive.
pub fn find_policy_override(headers: &HeaderMap) -> Option<String> {
    for name in headers.keys() {
        let name = name.as_str();
        if is_override_header(name) {
            return Some(name.to_string());
        }
    }
    None
}
