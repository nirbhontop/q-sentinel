//! Policy parsing-time validation and normalization. Every check here runs
//! once at load; a failure is a startup error (fail closed).

use super::{DeploymentMode, Policy, PolicyError, MAX_REPLAY_WINDOW_SECS, POLICY_SCHEMA_VERSION};

impl Policy {
    pub(super) fn validate(&mut self) -> Result<(), PolicyError> {
        if self.schema_version != POLICY_SCHEMA_VERSION {
            return Err(PolicyError::Invalid(format!(
                "unsupported schema_version {} (expected {POLICY_SCHEMA_VERSION})",
                self.schema_version
            )));
        }

        // In secure mode, an empty allowlist is a startup error: it would
        // silently accept any self-generated key, which is the wrong default
        // for any non-development deployment.
        if self.deployment_mode == DeploymentMode::Secure && self.allowed_key_sha3.is_empty() {
            return Err(PolicyError::Invalid(
                "deployment_mode = \"secure\" requires a non-empty allowed_key_sha3 list; \
                 add trusted key fingerprints or switch to deployment_mode = \"development\" \
                 for local testing"
                    .into(),
            ));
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

        // Validate and normalize the allowed_methods list.
        let mut methods = Vec::with_capacity(self.allowed_methods.len());
        for entry in &self.allowed_methods {
            let method = entry.trim().to_string();
            if method.is_empty() {
                return Err(PolicyError::Invalid(
                    "allowed_methods entry must not be empty".into(),
                ));
            }
            if method.len() > 128 {
                return Err(PolicyError::Invalid(format!(
                    "allowed_methods entry `{method}` exceeds 128 characters"
                )));
            }
            if method.bytes().any(|b| b.is_ascii_control()) {
                return Err(PolicyError::Invalid(format!(
                    "allowed_methods entry `{method}` contains control characters"
                )));
            }
            if !methods.contains(&method) {
                methods.push(method);
            }
        }
        self.allowed_methods = methods;
        self.allowed_methods_set = self.allowed_methods.iter().cloned().collect();

        Ok(())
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
