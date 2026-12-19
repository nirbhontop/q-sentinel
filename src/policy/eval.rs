//! Policy evaluation: key revocation/allowlist precedence, path and method
//! checks, and request-header override detection.

use http::HeaderMap;
use subtle::ConstantTimeEq;

use super::{DeploymentMode, Policy, OVERRIDE_HEADERS, OVERRIDE_PREFIX};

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

    /// Revocation takes precedence.
    ///
    /// In `development` mode, an empty allowlist accepts any non-revoked key.
    /// In `secure` mode, an empty allowlist is a startup error (see `validate`),
    /// so reaching here with an empty list in secure mode is unreachable; we
    /// conservatively deny to be safe.
    pub fn is_key_allowed(&self, fingerprint_sha3: &str) -> bool {
        // A malformed fingerprint is never allowed, including under an open
        // development allowlist: it cannot be checked against revocation.
        let Some(candidate) = candidate_fingerprint(fingerprint_sha3) else {
            return false;
        };
        if self.contains_fingerprint(&self.revoked_key_sha3, &candidate) {
            return false;
        }
        if self.allowed_key_sha3.is_empty() {
            // secure mode: deny (should have been caught by validate; defend anyway)
            return self.deployment_mode == DeploymentMode::Development;
        }
        self.contains_fingerprint(&self.allowed_key_sha3, &candidate)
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
