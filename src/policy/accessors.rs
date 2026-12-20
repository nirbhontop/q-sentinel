//! Read-only accessors. There are no setters: a loaded policy cannot change.

use std::path::Path;

use super::{DeploymentMode, Identity, Policy};

impl Policy {
    pub fn schema_version(&self) -> u32 {
        self.schema_version
    }

    pub fn deployment_mode(&self) -> &DeploymentMode {
        &self.deployment_mode
    }

    pub fn is_secure_mode(&self) -> bool {
        self.deployment_mode == DeploymentMode::Secure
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

    pub fn allowed_methods(&self) -> &[String] {
        &self.allowed_methods
    }

    /// Global tool allowlist; `None` when not configured.
    pub fn allowed_tools(&self) -> Option<&[String]> {
        self.allowed_tools.as_deref()
    }

    pub fn identities(&self) -> &[Identity] {
        &self.identities
    }

    /// True when `method` is in the configured `allowed_methods` list.
    pub fn is_method_allowed(&self, method: &str) -> bool {
        self.allowed_methods_set.contains(method)
    }

    /// SHA3-256 of the exact policy bytes, for operator pinning and audit.
    pub fn sha3_hex(&self) -> &str {
        &self.raw_sha3
    }
}
