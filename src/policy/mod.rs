//! Immutable policy engine.
//!
//! The policy is loaded exactly once at process startup, validated, and then
//! shared as an `Arc<Policy>` with private fields. There is no setter, no
//! reload path, and no way for an HTTP header, a JSON-RPC field, or an
//! upstream response to change a decision that has already been made.
//!
//! ## Deployment modes
//!
//! `deployment_mode = "secure"` is the default. A policy that omits the key
//! gets it, and the loader then requires all of:
//!
//! * `require_ml_dsa = true`;
//! * at least one trusted key, from `allowed_key_sha3` or an `[[identity]]`;
//! * `replay_state_path`, so replay protection survives a restart;
//! * `allow_classical_fallback = false` and `audit_fail_closed = true`.
//!
//! Any of these missing is a startup error. `tools/call` is denied unless the
//! caller's identity (or the global `allowed_tools`) names the tool.
//!
//! `deployment_mode = "development"` must be written explicitly. It allows an
//! open allowlist (any non-revoked key), in-memory replay state, and any tool
//! name when no tool list is configured. It is for local testing only.
//!
//! ## Authorization
//!
//! `allowed_methods` is the global ceiling of JSON-RPC methods. Each
//! `[[identity]]` binds one key fingerprint to a name and may narrow the
//! methods (`allowed_methods`, which must be a subset of the global list) and
//! the tools (`allowed_tools`) that key may call. A key listed only in
//! `allowed_key_sha3` uses the global lists.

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

/// Deployment mode controls the trust posture. See the module docs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DeploymentMode {
    /// Open allowlist, optional persistence, permissive tools. Must be chosen
    /// explicitly; for local testing only.
    Development,
    /// The default. Signatures, an explicit trusted key set, persistent
    /// replay state, PQ-only TLS and fail-closed audit are all mandatory.
    #[default]
    Secure,
}

/// Longest accepted identity name.
pub const MAX_IDENTITY_NAME: usize = 64;

/// Longest accepted method or tool name in a policy list.
pub const MAX_NAME_LEN: usize = 128;

/// One trusted key and what it may do. Lists here can only narrow the global
/// policy, never widen it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    /// Label written to the audit log on a denial.
    name: String,
    /// SHA3-256 fingerprint of the ML-DSA-65 public key, lowercase hex.
    key_sha3: String,
    /// Methods this key may call; must be a subset of the global
    /// `allowed_methods`. Omitted: the global list.
    #[serde(default)]
    allowed_methods: Option<Vec<String>>,
    /// Tools this key may call via `tools/call`. Omitted: the global
    /// `allowed_tools`.
    #[serde(default)]
    allowed_tools: Option<Vec<String>>,
}

/// Why a request was not authorized. `detail()` is the audit text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthzDenial {
    Method {
        method: String,
        identity: Option<String>,
    },
    Tool {
        tool: String,
        identity: Option<String>,
    },
}

impl AuthzDenial {
    pub fn detail(&self) -> String {
        let (field, value, identity) = match self {
            Self::Method { method, identity } => ("method", method, identity),
            Self::Tool { tool, identity } => ("tool", tool, identity),
        };
        match identity {
            Some(name) => format!("{field}={value} identity={name}"),
            None => format!("{field}={value}"),
        }
    }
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
    /// Tools any trusted key may call via `tools/call`, unless its identity
    /// sets its own list. Omitted: no tools in secure mode, any tool in
    /// development mode.
    #[serde(default)]
    allowed_tools: Option<Vec<String>>,
    /// Per-key authorization, written as `[[identity]]` tables.
    #[serde(default, rename = "identity")]
    identities: Vec<Identity>,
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

impl Identity {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn key_sha3(&self) -> &str {
        &self.key_sha3
    }

    pub fn allowed_methods(&self) -> Option<&[String]> {
        self.allowed_methods.as_deref()
    }

    pub fn allowed_tools(&self) -> Option<&[String]> {
        self.allowed_tools.as_deref()
    }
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
        let policy = Self::parse(&text)?;
        if policy.is_secure_mode() {
            check_not_writable_by_others(path)?;
        }
        Ok(policy)
    }

    /// Parse a policy from TOML text. Used by `load` and by tests.
    pub fn parse(text: &str) -> Result<Self, PolicyError> {
        let mut policy: Policy = toml::from_str(text)?;
        policy.raw_sha3 = hex::encode(Sha3_256::digest(text.as_bytes()));
        policy.validate()?;
        Ok(policy)
    }
}

/// In secure mode the policy is the trust root: anyone who can write it can
/// grant themselves keys and tools. On Unix, a file writable by its group or
/// by other users is refused, as sshd does for its own configuration.
/// Windows ACLs are not inspected.
#[cfg(unix)]
fn check_not_writable_by_others(path: &Path) -> Result<(), PolicyError> {
    use std::os::unix::fs::PermissionsExt as _;
    let metadata = std::fs::metadata(path).map_err(|source| PolicyError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    let mode = metadata.permissions().mode();
    if mode & 0o022 != 0 {
        return Err(PolicyError::Invalid(format!(
            "secure mode refuses policy file {} with mode {:o}: it is writable by group or \
             other users; run chmod go-w on it",
            path.display(),
            mode & 0o777
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_not_writable_by_others(_path: &Path) -> Result<(), PolicyError> {
    Ok(())
}

#[cfg(test)]
mod tests;
