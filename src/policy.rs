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

/// Maximum accepted request header block, in bytes. Headers larger than this
/// are rejected before axum buffers an unbounded map.
pub const MAX_HEADER_BYTES: usize = 64 * 1024;

fn default_max_replay_entries() -> usize {
    100_000
}

fn default_max_body_bytes() -> usize {
    2 * 1024 * 1024
}

fn default_max_stream_bytes() -> usize {
    8 * 1024 * 1024
}

fn default_stream_chunk_timeout_secs() -> u64 {
    15
}

fn default_max_stream_duration_secs() -> u64 {
    300
}

fn default_max_idle_per_host() -> usize {
    8
}

fn default_idle_timeout_secs() -> u64 {
    60
}

fn default_max_concurrent_requests() -> usize {
    64
}

fn default_max_concurrent_streams() -> usize {
    32
}

fn default_request_timeout_secs() -> u64 {
    30
}

fn default_connect_timeout_secs() -> u64 {
    10
}

fn default_false() -> bool {
    false
}

fn default_true() -> bool {
    true
}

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
    /// Empty means any non-revoked ML-DSA-65 key is accepted. Non-empty turns
    /// the proxy into an allowlist verifier. Revocation always wins.
    #[serde(default)]
    allowed_key_sha3: Vec<String>,
    /// Hard ceiling on in-memory nonce records.
    #[serde(default = "default_max_replay_entries")]
    max_replay_entries: usize,
    /// Optional JSONL WAL that survives restarts.
    #[serde(default)]
    replay_state_path: Option<PathBuf>,
    /// Maximum buffered request or non-streaming response body.
    #[serde(default = "default_max_body_bytes")]
    max_body_bytes: usize,
    /// Maximum bytes relayed for one streaming response.
    #[serde(default = "default_max_stream_bytes")]
    max_stream_bytes: usize,
    /// Maximum idle gap between two streaming chunks.
    #[serde(default = "default_stream_chunk_timeout_secs")]
    stream_chunk_timeout_secs: u64,
    /// Hard ceiling on the wall-clock lifetime of one streamed response.
    #[serde(default = "default_max_stream_duration_secs")]
    max_stream_duration_secs: u64,
    /// Idle upstream connections kept per authority + policy digest.
    #[serde(default = "default_max_idle_per_host")]
    max_idle_per_host: usize,
    /// Age after which an idle pooled connection is evicted.
    #[serde(default = "default_idle_timeout_secs")]
    idle_timeout_secs: u64,
    /// Maximum simultaneously in-flight proxy requests.
    #[serde(default = "default_max_concurrent_requests")]
    max_concurrent_requests: usize,
    /// Maximum simultaneously relaying streaming responses.
    #[serde(default = "default_max_concurrent_streams")]
    max_concurrent_streams: usize,
    /// Total wall-clock budget for one non-streaming request (connect + send +
    /// read), covering the case where every individual step is within its own
    /// timeout but the sum is not.
    #[serde(default = "default_request_timeout_secs")]
    request_timeout_secs: u64,
    /// Budget for one upstream TCP connect attempt.
    #[serde(default = "default_connect_timeout_secs")]
    connect_timeout_secs: u64,
    /// Paths the proxy will forward. Empty means `/mcp` only; a configured
    /// list replaces the default. Paths are matched exactly after decoding.
    #[serde(default)]
    allowed_paths: Vec<String>,
    /// When true, a failed audit write rejects the request (503). When false,
    /// the request proceeds and the failure is reported on stderr and in
    /// metrics. Either way a write failure is never silent.
    #[serde(default = "default_true")]
    audit_fail_closed: bool,
    /// Health and metrics endpoints respond only to loopback peers unless this
    /// is enabled. They never carry secrets, but they reveal policy digests,
    /// upstream addresses, and rejection counters.
    #[serde(default = "default_false")]
    allow_remote_health_metrics: bool,
    /// Optional PEM bundle trusted in addition to the Mozilla roots.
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
            let value = normalize_fingerprint(entry, "revoked_key_sha3")?;
            if !normalized.contains(&value) {
                normalized.push(value);
            }
        }
        self.revoked_key_sha3 = normalized;

        let mut allowed = Vec::with_capacity(self.allowed_key_sha3.len());
        for entry in &self.allowed_key_sha3 {
            let value = normalize_fingerprint(entry, "allowed_key_sha3")?;
            if !allowed.contains(&value) {
                allowed.push(value);
            }
        }
        self.allowed_key_sha3 = allowed;

        if self.max_replay_entries == 0 {
            return Err(PolicyError::Invalid(
                "max_replay_entries must be greater than zero".into(),
            ));
        }
        if self.max_replay_entries > 10_000_000 {
            return Err(PolicyError::Invalid(
                "max_replay_entries exceeds the maximum of 10000000".into(),
            ));
        }
        if self.max_body_bytes == 0 || self.max_body_bytes > 64 * 1024 * 1024 {
            return Err(PolicyError::Invalid(
                "max_body_bytes must be between 1 and 67108864".into(),
            ));
        }
        if self.max_stream_bytes == 0 || self.max_stream_bytes > 1024 * 1024 * 1024 {
            return Err(PolicyError::Invalid(
                "max_stream_bytes must be between 1 and 1073741824".into(),
            ));
        }
        if self.stream_chunk_timeout_secs == 0 || self.stream_chunk_timeout_secs > 300 {
            return Err(PolicyError::Invalid(
                "stream_chunk_timeout_secs must be between 1 and 300".into(),
            ));
        }
        if self.max_stream_duration_secs == 0 || self.max_stream_duration_secs > 3600 {
            return Err(PolicyError::Invalid(
                "max_stream_duration_secs must be between 1 and 3600".into(),
            ));
        }
        if self.max_idle_per_host > 64 {
            return Err(PolicyError::Invalid(
                "max_idle_per_host must not exceed 64".into(),
            ));
        }
        if self.idle_timeout_secs == 0 || self.idle_timeout_secs > 3600 {
            return Err(PolicyError::Invalid(
                "idle_timeout_secs must be between 1 and 3600".into(),
            ));
        }
        if self.max_concurrent_requests == 0 || self.max_concurrent_requests > 10_000 {
            return Err(PolicyError::Invalid(
                "max_concurrent_requests must be between 1 and 10000".into(),
            ));
        }
        if self.max_concurrent_streams == 0
            || self.max_concurrent_streams > self.max_concurrent_requests
        {
            return Err(PolicyError::Invalid(
                "max_concurrent_streams must be between 1 and max_concurrent_requests".into(),
            ));
        }
        if self.request_timeout_secs == 0 || self.request_timeout_secs > 3600 {
            return Err(PolicyError::Invalid(
                "request_timeout_secs must be between 1 and 3600".into(),
            ));
        }
        if self.connect_timeout_secs == 0 || self.connect_timeout_secs > 300 {
            return Err(PolicyError::Invalid(
                "connect_timeout_secs must be between 1 and 300".into(),
            ));
        }
        if self.connect_timeout_secs > self.request_timeout_secs {
            return Err(PolicyError::Invalid(
                "connect_timeout_secs must not exceed request_timeout_secs".into(),
            ));
        }
        if let Some(path) = &self.replay_state_path {
            if path.as_os_str().is_empty() {
                return Err(PolicyError::Invalid(
                    "replay_state_path must not be an empty path".into(),
                ));
            }
        }

        if let Some(ca) = &self.upstream_ca_pem {
            if ca.as_os_str().is_empty() {
                return Err(PolicyError::Invalid(
                    "upstream_ca_pem must not be an empty path".into(),
                ));
            }
        }

        // Normalize the path allowlist. An empty list means the single
        // well-known MCP endpoint, never "anything".
        if self.allowed_paths.is_empty() {
            self.allowed_paths.push("/mcp".to_string());
        }
        let mut paths = Vec::with_capacity(self.allowed_paths.len());
        for entry in &self.allowed_paths {
            if !is_valid_path(entry) {
                return Err(PolicyError::Invalid(format!(
                    "allowed_paths entry `{entry}` must start with `/`, contain no query, fragment, or control characters"
                )));
            }
            if !paths.contains(entry) {
                paths.push(entry.clone());
            }
        }
        self.allowed_paths = paths;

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

    pub fn allowed_key_sha3(&self) -> &[String] {
        &self.allowed_key_sha3
    }

    pub fn max_replay_entries(&self) -> usize {
        self.max_replay_entries
    }

    pub fn replay_state_path(&self) -> Option<&Path> {
        self.replay_state_path.as_deref()
    }

    pub fn max_body_bytes(&self) -> usize {
        self.max_body_bytes
    }

    pub fn max_stream_bytes(&self) -> usize {
        self.max_stream_bytes
    }

    pub fn stream_chunk_timeout_secs(&self) -> u64 {
        self.stream_chunk_timeout_secs
    }

    pub fn max_stream_duration_secs(&self) -> u64 {
        self.max_stream_duration_secs
    }

    pub fn max_idle_per_host(&self) -> usize {
        self.max_idle_per_host
    }

    pub fn idle_timeout_secs(&self) -> u64 {
        self.idle_timeout_secs
    }

    pub fn max_concurrent_requests(&self) -> usize {
        self.max_concurrent_requests
    }

    pub fn max_concurrent_streams(&self) -> usize {
        self.max_concurrent_streams
    }

    pub fn request_timeout_secs(&self) -> u64 {
        self.request_timeout_secs
    }

    pub fn connect_timeout_secs(&self) -> u64 {
        self.connect_timeout_secs
    }

    pub fn allowed_paths(&self) -> &[String] {
        &self.allowed_paths
    }

    pub fn audit_fail_closed(&self) -> bool {
        self.audit_fail_closed
    }

    pub fn allow_remote_health_metrics(&self) -> bool {
        self.allow_remote_health_metrics
    }

    pub fn upstream_ca_pem(&self) -> Option<&Path> {
        self.upstream_ca_pem.as_deref()
    }

    /// SHA3-256 of the exact policy bytes, for operator pinning and audit.
    pub fn sha3_hex(&self) -> &str {
        &self.raw_sha3
    }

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

    /// Revocation takes precedence. An empty allowlist accepts any key that is
    /// not revoked; a non-empty allowlist accepts only listed, non-revoked keys.
    pub fn is_key_allowed(&self, fingerprint_sha3: &str) -> bool {
        if self.is_revoked(fingerprint_sha3) {
            return false;
        }
        if self.allowed_key_sha3.is_empty() {
            return true;
        }
        let Some(candidate) = candidate_fingerprint(fingerprint_sha3) else {
            return false;
        };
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

fn is_valid_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains(['?', '#'])
        && !path.bytes().any(|byte| byte.is_ascii_control())
}

fn normalize_fingerprint(entry: &str, field: &str) -> Result<String, PolicyError> {
    let value = entry.trim().to_ascii_lowercase();
    let valid = value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit());
    if !valid {
        return Err(PolicyError::Invalid(format!(
            "{field} entry `{entry}` is not a 64-character hex SHA3-256 digest"
        )));
    }
    Ok(value)
}

fn candidate_fingerprint(fingerprint_sha3: &str) -> Option<Vec<u8>> {
    let candidate = fingerprint_sha3.trim().to_ascii_lowercase();
    if candidate.len() != 64 {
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
        assert!(policy.allowed_key_sha3().is_empty());
        assert!(policy.replay_state_path().is_none());
        assert!(policy.upstream_ca_pem().is_none());
        assert_eq!(policy.max_replay_entries(), 100_000);
        assert_eq!(policy.max_body_bytes(), 2 * 1024 * 1024);
        assert_eq!(policy.max_stream_bytes(), 8 * 1024 * 1024);
        assert_eq!(policy.stream_chunk_timeout_secs(), 15);
        assert_eq!(policy.max_stream_duration_secs(), 300);
        assert_eq!(policy.max_idle_per_host(), 8);
        assert_eq!(policy.idle_timeout_secs(), 60);
        assert_eq!(policy.max_concurrent_requests(), 64);
        assert_eq!(policy.max_concurrent_streams(), 32);
        assert_eq!(policy.request_timeout_secs(), 30);
        assert_eq!(policy.connect_timeout_secs(), 10);
        assert!(policy.audit_fail_closed());
        assert!(!policy.allow_remote_health_metrics());
        assert_eq!(policy.allowed_paths(), ["/mcp".to_string()]);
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

    #[test]
    fn allowlist_rotation_and_revocation_precedence() {
        let allowed = "aa".repeat(32);
        let revoked = "bb".repeat(32);
        let outsider = "cc".repeat(32);
        let base = VALID.replace("revoked_key_sha3 = []\n", "");
        let text = format!(
            "{base}\nallowed_key_sha3 = [\"{allowed}\", \"{revoked}\"]\nrevoked_key_sha3 = [\"{revoked}\"]\n"
        );
        let policy = Policy::parse(&text).unwrap();
        assert!(policy.is_key_allowed(&allowed));
        assert!(!policy.is_key_allowed(&revoked));
        assert!(policy.is_revoked(&revoked));
        assert!(!policy.is_key_allowed(&outsider));
    }

    #[test]
    fn empty_allowlist_accepts_any_non_revoked_key() {
        let policy = Policy::parse(VALID).unwrap();
        assert!(policy.is_key_allowed(&"dd".repeat(32)));
        let revoked = "ee".repeat(32);
        let base = VALID.replace("revoked_key_sha3 = []\n", "");
        let text = format!("{base}\nrevoked_key_sha3 = [\"{revoked}\"]\n");
        let policy = Policy::parse(&text).unwrap();
        assert!(!policy.is_key_allowed(&revoked));
    }

    #[test]
    fn new_capacity_and_stream_fields_are_bounded() {
        for (field, value) in [
            ("max_replay_entries", "0"),
            ("max_body_bytes", "0"),
            ("max_stream_bytes", "0"),
            ("stream_chunk_timeout_secs", "0"),
            ("max_stream_duration_secs", "0"),
            ("idle_timeout_secs", "0"),
            ("max_idle_per_host", "65"),
            ("max_concurrent_requests", "0"),
            ("max_concurrent_streams", "0"),
            ("request_timeout_secs", "0"),
            ("connect_timeout_secs", "0"),
        ] {
            let text = format!("{VALID}\n{field} = {value}\n");
            assert!(Policy::parse(&text).is_err(), "{field} = {value} accepted");
        }
        let text = format!("{VALID}\nreplay_state_path = \"replay.jsonl\"\n");
        let policy = Policy::parse(&text).unwrap();
        assert_eq!(
            policy.replay_state_path().unwrap().to_string_lossy(),
            "replay.jsonl"
        );
    }

    #[test]
    fn stream_limit_cannot_exceed_request_limit() {
        let text = format!("{VALID}\nmax_concurrent_requests = 4\nmax_concurrent_streams = 8\n");
        assert!(Policy::parse(&text).is_err());
        let text = format!("{VALID}\nmax_concurrent_requests = 4\nmax_concurrent_streams = 4\n");
        assert!(Policy::parse(&text).is_ok());
    }

    #[test]
    fn connect_timeout_cannot_exceed_request_timeout() {
        let text = format!("{VALID}\nrequest_timeout_secs = 5\nconnect_timeout_secs = 10\n");
        assert!(Policy::parse(&text).is_err());
    }

    #[test]
    fn rejects_malformed_allowlist_entries() {
        let bad = format!("{VALID}\nallowed_key_sha3 = [\"nothex\"]\n");
        assert!(Policy::parse(&bad).is_err());
    }

    #[test]
    fn path_allowlist_defaults_and_validates() {
        let policy = Policy::parse(VALID).unwrap();
        assert!(policy.is_path_allowed("/mcp"));
        assert!(!policy.is_path_allowed("/admin"));
        assert!(!policy.is_path_allowed("/mcp/extra"));

        let text = format!("{VALID}\nallowed_paths = [\"/mcp\", \"/rpc\"]\n");
        let policy = Policy::parse(&text).unwrap();
        assert!(policy.is_path_allowed("/mcp"));
        assert!(policy.is_path_allowed("/rpc"));
        assert!(!policy.is_path_allowed("/rpc/"));

        for bad in ["mcp", "/mcp?x=1", "/mcp#frag", "/mcp\n"] {
            let text = format!(
                "{VALID}\nallowed_paths = [\"{}\"]\n",
                bad.replace('\n', "\\n")
            );
            assert!(Policy::parse(&text).is_err(), "accepted path `{bad}`");
        }
    }

    #[test]
    fn shipped_example_policy_parses() {
        let policy = Policy::parse(include_str!("../policy.example.toml")).unwrap();
        assert!(!policy.allow_classical_fallback());
        assert!(policy.require_ml_dsa());
        assert!(policy.allowed_key_sha3().is_empty());
        assert!(policy.revoked_key_sha3().is_empty());
    }
}
