//! Serde defaults for optional policy keys. Each value here is still checked
//! by `validate.rs`; a default never bypasses validation.

use super::{DeploymentMode, DEFAULT_ALLOWED_METHODS};

pub(super) fn default_max_replay_entries() -> usize {
    100_000
}

pub(super) fn default_max_body_bytes() -> usize {
    2 * 1024 * 1024
}

pub(super) fn default_max_stream_bytes() -> usize {
    8 * 1024 * 1024
}

pub(super) fn default_stream_chunk_timeout_secs() -> u64 {
    15
}

pub(super) fn default_max_stream_duration_secs() -> u64 {
    300
}

pub(super) fn default_max_idle_per_host() -> usize {
    8
}

pub(super) fn default_idle_timeout_secs() -> u64 {
    60
}

pub(super) fn default_max_concurrent_requests() -> usize {
    64
}

pub(super) fn default_max_concurrent_streams() -> usize {
    32
}

pub(super) fn default_request_timeout_secs() -> u64 {
    30
}

pub(super) fn default_connect_timeout_secs() -> u64 {
    10
}

pub(super) fn default_false() -> bool {
    false
}

pub(super) fn default_true() -> bool {
    true
}

pub(super) fn default_deployment_mode() -> DeploymentMode {
    DeploymentMode::Development
}

pub(super) fn default_allowed_methods() -> Vec<String> {
    DEFAULT_ALLOWED_METHODS
        .iter()
        .map(|s| s.to_string())
        .collect()
}
