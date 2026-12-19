//! Immutable policy engine.
//!
//! The policy is loaded exactly once at process startup, validated, and then
//! shared as an `Arc<Policy>` with private fields. There is no setter, no
//! reload path, and no way for an HTTP header, a JSON-RPC field, or an
//! upstream response to change a decision that has already been made.
//!
//! ## Deployment modes
//!
//! `deployment_mode = "development"` (default) preserves the original open-
//! allowlist behavior: an empty `allowed_key_sha3` accepts any non-revoked key.
//!
//! `deployment_mode = "secure"` requires an explicit, non-empty
//! `allowed_key_sha3` list. An empty allowlist in this mode is a startup error,
//! not a silent "trust everyone." Use this mode in any deployment beyond local
//! development.
//!
//! ## MCP method authorization
//!
//! `allowed_methods` lists the JSON-RPC method names the proxy will forward.
//! Requests whose `method` field is not in this list are rejected before
//! forwarding, even when signature verification passes. The default covers the
//! standard MCP methods; operators can restrict this further.

mod accessors;
mod defaults;
mod error;
mod eval;
mod validate;

pub use error::PolicyError;
pub use eval::{find_policy_override, is_override_header};

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

/// Only schema version 1 is understood. Unknown versions fail closed.
pub const POLICY_SCHEMA_VERSION: u32 = 1;

/// Deployment mode controls the trust posture for key allowlisting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DeploymentMode {
    /// An empty `allowed_key_sha3` accepts any non-revoked key. For local
    /// development only. This is the default to preserve backward compatibility.
    #[default]
    Development,
    /// An empty `allowed_key_sha3` is a startup error; every key must be
    /// explicitly registered. Required for any non-local deployment.
    Secure,
}

/// Standard MCP JSON-RPC methods allowed by default.
pub const DEFAULT_ALLOWED_METHODS: &[&str] = &[
    "initialize",
    "ping",
    "tools/list",
    "tools/call",
    "resources/list",
    "resources/read",
    "resources/subscribe",
    "resources/unsubscribe",
    "prompts/list",
    "prompts/get",
    "logging/setLevel",
    "completion/complete",
    "roots/list",
    "sampling/createMessage",
    "notifications/initialized",
    "notifications/progress",
    "notifications/message",
    "notifications/resources/updated",
    "notifications/resources/list_changed",
    "notifications/tools/list_changed",
    "notifications/prompts/list_changed",
    "notifications/roots/list_changed",
    "notifications/cancelled",
];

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

/// The validated policy document. Fields are private on purpose: a loaded
/// policy is read-only for the lifetime of the process.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    schema_version: u32,
    allow_classical_fallback: bool,
    require_ml_dsa: bool,
    replay_window_secs: u64,
    /// Controls trust posture. `"development"` (default): empty allowlist
    /// accepts any key. `"secure"`: empty allowlist is a startup error.
    #[serde(default = "defaults::default_deployment_mode")]
    deployment_mode: DeploymentMode,
    #[serde(default)]
    revoked_key_sha3: Vec<String>,
    /// In `secure` mode, this list must be non-empty. Revocation always wins.
    #[serde(default)]
    allowed_key_sha3: Vec<String>,
    /// JSON-RPC method names the proxy will forward after signature verification.
    /// Default: all standard MCP methods. An empty list rejects everything.
    #[serde(default = "defaults::default_allowed_methods")]
    allowed_methods: Vec<String>,
    /// Hard ceiling on in-memory nonce records.
    #[serde(default = "defaults::default_max_replay_entries")]
    max_replay_entries: usize,
    /// Optional JSONL WAL that survives restarts.
    #[serde(default)]
    replay_state_path: Option<PathBuf>,
    /// Maximum buffered request or non-streaming response body.
    #[serde(default = "defaults::default_max_body_bytes")]
    max_body_bytes: usize,
    /// Maximum bytes relayed for one streaming response.
    #[serde(default = "defaults::default_max_stream_bytes")]
    max_stream_bytes: usize,
    /// Maximum idle gap between two streaming chunks.
    #[serde(default = "defaults::default_stream_chunk_timeout_secs")]
    stream_chunk_timeout_secs: u64,
    /// Hard ceiling on the wall-clock lifetime of one streamed response.
    #[serde(default = "defaults::default_max_stream_duration_secs")]
    max_stream_duration_secs: u64,
    /// Idle upstream connections kept per authority + policy digest.
    #[serde(default = "defaults::default_max_idle_per_host")]
    max_idle_per_host: usize,
    /// Age after which an idle pooled connection is evicted.
    #[serde(default = "defaults::default_idle_timeout_secs")]
    idle_timeout_secs: u64,
    /// Maximum simultaneously in-flight proxy requests.
    #[serde(default = "defaults::default_max_concurrent_requests")]
    max_concurrent_requests: usize,
    /// Maximum simultaneously relaying streaming responses.
    #[serde(default = "defaults::default_max_concurrent_streams")]
    max_concurrent_streams: usize,
    /// Total wall-clock budget for one non-streaming request (connect + send +
    /// read), covering the case where every individual step is within its own
    /// timeout but the sum is not.
    #[serde(default = "defaults::default_request_timeout_secs")]
    request_timeout_secs: u64,
    /// Budget for one upstream TCP connect attempt.
    #[serde(default = "defaults::default_connect_timeout_secs")]
    connect_timeout_secs: u64,
    /// Paths the proxy will forward. Empty means `/mcp` only; a configured
    /// list replaces the default. Paths are matched exactly after decoding.
    #[serde(default)]
    allowed_paths: Vec<String>,
    /// When true, a failed audit write rejects the request (503). When false,
    /// the request proceeds and the failure is reported on stderr and in
    /// metrics. Either way a write failure is never silent.
    #[serde(default = "defaults::default_true")]
    audit_fail_closed: bool,
    /// Health and metrics endpoints respond only to loopback peers unless this
    /// is enabled. They never carry secrets, but they reveal policy digests,
    /// upstream addresses, and rejection counters.
    #[serde(default = "defaults::default_false")]
    allow_remote_health_metrics: bool,
    /// Optional PEM bundle trusted in addition to the Mozilla roots.
    #[serde(default)]
    upstream_ca_pem: Option<PathBuf>,
    #[serde(skip)]
    raw_sha3: String,
    /// Precomputed set for O(1) method lookup; never serialized.
    #[serde(skip)]
    allowed_methods_set: HashSet<String>,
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
}

#[cfg(test)]
mod tests;
