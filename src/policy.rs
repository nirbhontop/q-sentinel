//! Immutable policy engine.
//!
//! The policy is loaded exactly once at process startup, validated, and then
//! shared as an `Arc<Policy>` with private fields. There is no setter, no
//! reload path, and no way for an HTTP header, a JSON-RPC field, or an
//! upstream response to change a decision that has already been made.

use std::io;
use std::path::{Path, PathBuf};

use http::HeaderMap;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Only schema version 1 is understood. Unknown versions fail closed.
pub const POLICY_SCHEMA_VERSION: u32 = 1;

/// Header names that try to override runtime policy. These are rejected before
/// any verification or forwarding takes place.
pub const OVERRIDE_HEADERS: [&str; 2] = ["x-allow-classical", "x-skip-verify"];

/// Any header with this prefix is treated as a policy override attempt.
pub const OVERRIDE_PREFIX: &str = "x-qsentinel-override-";

/// Largest replay window accepted by the loader (7 days).
pub const MAX_REPLAY_WINDOW_SECS: u64 = 7 * 24 * 60 * 60;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("failed to read policy file {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("policy file is not valid UTF-8: {0}")]
    Encoding(#[from] std::string::FromUtf8Error),
    #[error("failed to parse policy TOML: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("policy is invalid: {0}")]
    Invalid(String),
}

/// The validated policy document. Fields are private on purpose: a loaded
/// policy is read-only for the lifetime of the process.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    schema_version: u32,
    allow_classical_fallback: bool,
    require_ml_dsa: bool,
    replay_window_secs: u64,
    #[serde(default)]
    revoked_key_sha3: Vec<String>,
    /// Optional PEM bundle trusted in addition to the Mozilla roots. This lets
    /// an operator pin a private upstream CA without weakening verification.
    #[serde(default)]
    upstream_ca_pem: Option<PathBuf>,
    #[serde(skip)]
    raw_sha3: String,
}

impl Policy {
    /// Read, parse, and validate a policy file. This is the only constructor
    /// used by the binary; it runs once before the listener is bound.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, PolicyError> {
        let path = path.as_ref();
        let raw = std::fs::read(path).map_err(|source| PolicyError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let text = String::from_utf8(raw)?;
        Self::parse(&text)
    }

    /// Parse a policy from TOML text. Used by `load` and by tests.
    pub fn parse(text: &str) -> Result<Self, PolicyError> {
        let mut policy: Policy = toml::from_str(text)?;
        policy.raw_sha3 = hex::encode(Sha3_256::digest(text.as_bytes()));
        policy.validate()?;
        Ok(policy)
    }

    fn validate(&mut self) -> Result<(), PolicyError> {
        if self.schema_version != POLICY_SCHEMA_VERSION {
            return Err(PolicyError::Invalid(format!(
                "unsupported schema_version {} (expected {POLICY_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        if self.replay_window_secs == 0 {
            return Err(PolicyError::Invalid(
                "replay_window_secs must be greater than zero".into(),
            ));
        }
        if self.replay_window_secs > MAX_REPLAY_WINDOW_SECS {
            return Err(PolicyError::Invalid(format!(
                "replay_window_secs {} exceeds the maximum of {MAX_REPLAY_WINDOW_SECS}",
                self.replay_window_secs
            )));
        }

        let mut normalized = Vec::with_capacity(self.revoked_key_sha3.len());
        for entry in &self.revoked_key_sha3 {
            let value = entry.trim().to_ascii_lowercase();
            let valid = value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit());
            if !valid {
                return Err(PolicyError::Invalid(format!(
                    "revoked_key_sha3 entry `{entry}` is not a 64-character hex SHA3-256 digest"
                )));
            }
            if !normalized.contains(&value) {
                normalized.push(value);
            }
        }
        self.revoked_key_sha3 = normalized;

        if let Some(ca) = &self.upstream_ca_pem {
            if ca.as_os_str().is_empty() {
                return Err(PolicyError::Invalid(
                    "upstream_ca_pem must not be an empty path".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn schema_version(&self) -> u32 {
        self.schema_version
    }

    pub fn allow_classical_fallback(&self) -> bool {
        self.allow_classical_fallback
    }

    pub fn require_ml_dsa(&self) -> bool {
        self.require_ml_dsa
    }

    pub fn replay_window_secs(&self) -> u64 {
        self.replay_window_secs
    }

    pub fn revoked_key_sha3(&self) -> &[String] {
        &self.revoked_key_sha3
    }

    pub fn upstream_ca_pem(&self) -> Option<&Path> {
        self.upstream_ca_pem.as_deref()
    }

    /// SHA3-256 of the exact policy bytes, for operator pinning and audit.
    pub fn sha3_hex(&self) -> &str {
        &self.raw_sha3
    }

    /// Constant-time membership check of a hex-encoded public-key fingerprint.
    /// The fingerprint itself is public data; constant-time comparison keeps
    /// the check uniform and cheap.
    pub fn is_revoked(&self, fingerprint_sha3: &str) -> bool {
        let candidate = fingerprint_sha3.trim().to_ascii_lowercase();
        if candidate.len() != 64 {
            return false;
        }
        let candidate = candidate.as_bytes();
        let mut revoked = 0u8;
        for entry in &self.revoked_key_sha3 {
            revoked |= u8::from(entry.as_bytes().ct_eq(candidate).unwrap_u8() == 1);
        }
        revoked == 1
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use http::header::HeaderValue;
    use http::HeaderName;

    const VALID: &str = r#"
schema_version = 1
allow_classical_fallback = false
require_ml_dsa = true
replay_window_secs = 300
revoked_key_sha3 = []
"#;

    #[test]
    fn parses_valid_policy_and_pins_digest() {
        let policy = Policy::parse(VALID).unwrap();
        assert!(!policy.allow_classical_fallback());
        assert!(policy.require_ml_dsa());
        assert_eq!(policy.replay_window_secs(), 300);
        assert_eq!(policy.sha3_hex().len(), 64);
        assert!(policy.revoked_key_sha3().is_empty());
        assert!(policy.upstream_ca_pem().is_none());
    }

    #[test]
    fn rejects_unknown_fields() {
        let text = format!("{VALID}\nallow_everything = true\n");
        assert!(Policy::parse(&text).is_err());
    }

    #[test]
    fn rejects_zero_and_absurd_windows() {
        let zero = VALID.replace("replay_window_secs = 300", "replay_window_secs = 0");
        assert!(Policy::parse(&zero).is_err());
        let huge = VALID.replace("replay_window_secs = 300", "replay_window_secs = 999999999");
        assert!(Policy::parse(&huge).is_err());
    }

    #[test]
    fn rejects_malformed_revocation_entries() {
        let bad = VALID.replace("revoked_key_sha3 = []", "revoked_key_sha3 = [\"abc\"]");
        assert!(Policy::parse(&bad).is_err());
    }

    #[test]
    fn normalizes_and_matches_revocations() {
        let fingerprint = "ab".repeat(32);
        let upper = fingerprint.to_uppercase();
        let text = VALID.replace(
            "revoked_key_sha3 = []",
            &format!("revoked_key_sha3 = [\"{upper}\"]"),
        );
        let policy = Policy::parse(&text).unwrap();
        assert_eq!(policy.revoked_key_sha3()[0], fingerprint);
        assert!(policy.is_revoked(&fingerprint));
        assert!(!policy.is_revoked(&"cd".repeat(32)));
    }

    #[test]
    fn detects_override_headers_case_insensitively() {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-allow-classical"),
            HeaderValue::from_static("true"),
        );
        assert_eq!(
            find_policy_override(&headers).as_deref(),
            Some("x-allow-classical")
        );

        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-skip-verify"),
            HeaderValue::from_static("1"),
        );
        assert!(find_policy_override(&headers).is_some());

        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-qsentinel-override-downgrade"),
            HeaderValue::from_static("1"),
        );
        assert!(find_policy_override(&headers).is_some());

        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-request-id"),
            HeaderValue::from_static("7"),
        );
        assert!(find_policy_override(&headers).is_none());
    }
}
