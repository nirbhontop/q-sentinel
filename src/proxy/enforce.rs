use std::sync::Arc;

use axum::body::Bytes;
use axum::http::HeaderMap;

use crate::crypto::{self, EnvelopeContext, ReplayError};

use super::state::{Metrics, ReplayReason, SigReason, REPLAY_ERROR_REASONS};
use super::ProxyState;

pub(super) enum EnvelopeFailure {
    MissingHeader(&'static str),
    MalformedHeader(&'static str),
    UnsupportedVersion,
    StaleTimestamp {
        skew_secs: u64,
    },
    RevokedKey(String),
    KeyNotAllowed(String),
    InvalidSignature,
    Replay,
    /// The system clock is unusable, so freshness cannot be judged.
    ClockUnavailable,
    ReplayState {
        reason: ReplayReason,
        detail: String,
    },
}

impl EnvelopeFailure {
    pub(super) fn audit_fields(&self) -> (&'static str, String) {
        match self {
            Self::MissingHeader(name) => ("envelope_headers_missing", format!("header={name}")),
            Self::MalformedHeader(name) => ("envelope_headers_malformed", format!("header={name}")),
            Self::UnsupportedVersion => (
                "envelope_version_unsupported",
                format!("expected={}", crypto::ENVELOPE_VERSION),
            ),
            Self::StaleTimestamp { skew_secs } => {
                ("timestamp_out_of_window", format!("skew_secs={skew_secs}"))
            }
            Self::RevokedKey(fingerprint) => ("revoked_key", format!("fingerprint={fingerprint}")),
            Self::KeyNotAllowed(fingerprint) => {
                ("key_not_allowed", format!("fingerprint={fingerprint}"))
            }
            Self::InvalidSignature => (
                "envelope_signature_invalid",
                "algorithm=ml-dsa-65".to_string(),
            ),
            Self::Replay => ("nonce_replay", "duplicate_nonce".to_string()),
            Self::ClockUnavailable => (
                "clock_unavailable",
                "reason=system_clock_before_unix_epoch".to_string(),
            ),
            Self::ReplayState { reason, detail } => (
                "replay_state_error",
                format!(
                    "reason={} detail={detail}",
                    REPLAY_ERROR_REASONS[*reason as usize]
                ),
            ),
        }
    }

    pub(super) fn outcome(&self) -> super::state::Outcome {
        use super::state::Outcome;
        match self {
            Self::RevokedKey(_) => Outcome::Revoked,
            Self::Replay => Outcome::Replay,
            Self::ReplayState { .. } => Outcome::ReplayError,
            _ => Outcome::SigFailure,
        }
    }

    pub(super) fn status(&self) -> axum::http::StatusCode {
        use axum::http::StatusCode;
        match self {
            Self::ReplayState { .. } | Self::ClockUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::FORBIDDEN,
        }
    }

    pub(super) fn record(&self, metrics: &Metrics) {
        match self {
            Self::MissingHeader(_) => metrics.inc_sig(SigReason::MissingHeaders),
            Self::MalformedHeader(_) => metrics.inc_sig(SigReason::MalformedHeaders),
            Self::UnsupportedVersion => metrics.inc_sig(SigReason::UnsupportedVersion),
            // Counted with stale timestamps: in both cases freshness failed.
            Self::StaleTimestamp { .. } | Self::ClockUnavailable => {
                metrics.inc_sig(SigReason::StaleTimestamp)
            }
            Self::RevokedKey(_) => metrics.inc_sig(SigReason::RevokedKey),
            Self::KeyNotAllowed(_) => metrics.inc_sig(SigReason::KeyNotAllowed),
            Self::InvalidSignature => metrics.inc_sig(SigReason::InvalidSignature),
            Self::Replay => metrics.inc_replay(),
            Self::ReplayState { reason, .. } => metrics.inc_replay_error(*reason),
        }
    }
}

/// Fetch exactly one value for a header. Duplicates are rejected.
fn single_header<'a>(
    headers: &'a HeaderMap,
    name: &'static str,
) -> Result<&'a str, EnvelopeFailure> {
    let mut values = headers.get_all(name).iter();
    let first = values.next().ok_or(EnvelopeFailure::MissingHeader(name))?;
    if values.next().is_some() {
        return Err(EnvelopeFailure::MalformedHeader(name));
    }
    first
        .to_str()
        .map_err(|_| EnvelopeFailure::MalformedHeader(name))
}

fn parse_hex_header(
    headers: &HeaderMap,
    name: &'static str,
    expected_len: usize,
) -> Result<Vec<u8>, EnvelopeFailure> {
    let raw = single_header(headers, name)?;
    if raw.len() != expected_len {
        return Err(EnvelopeFailure::MalformedHeader(name));
    }
    hex::decode(raw).map_err(|_| EnvelopeFailure::MalformedHeader(name))
}

pub(super) async fn verify_envelope(
    state: &ProxyState,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    query: &str,
    body: Bytes,
) -> Result<(), EnvelopeFailure> {
    let version = single_header(headers, crypto::VERSION_HEADER)?;
    if version != crypto::ENVELOPE_VERSION {
        return Err(EnvelopeFailure::UnsupportedVersion);
    }

    let timestamp_raw = single_header(headers, crypto::TIMESTAMP_HEADER)?;
    let timestamp: u64 = timestamp_raw
        .parse()
        .map_err(|_| EnvelopeFailure::MalformedHeader(crypto::TIMESTAMP_HEADER))?;
    if timestamp_raw != timestamp.to_string() {
        return Err(EnvelopeFailure::MalformedHeader(crypto::TIMESTAMP_HEADER));
    }

    let nonce_raw = single_header(headers, crypto::NONCE_HEADER)?;
    if nonce_raw.len() != crypto::NONCE_HEX_LEN {
        return Err(EnvelopeFailure::MalformedHeader(crypto::NONCE_HEADER));
    }
    let nonce_bytes = hex::decode(nonce_raw)
        .map_err(|_| EnvelopeFailure::MalformedHeader(crypto::NONCE_HEADER))?;
    let nonce: [u8; crypto::NONCE_LEN] = nonce_bytes
        .as_slice()
        .try_into()
        .map_err(|_| EnvelopeFailure::MalformedHeader(crypto::NONCE_HEADER))?;
    let nonce_canonical = hex::encode(nonce);
    if nonce_raw != nonce_canonical {
        return Err(EnvelopeFailure::MalformedHeader(crypto::NONCE_HEADER));
    }

    let content_type = single_header(headers, "content-type")?;
    if content_type.is_empty() || content_type.len() > crypto::MAX_CONTENT_TYPE_LEN {
        return Err(EnvelopeFailure::MalformedHeader("content-type"));
    }

    let public_key = parse_hex_header(
        headers,
        crypto::PUBKEY_HEADER,
        crypto::ML_DSA_65_VERIFYING_KEY_HEX_LEN,
    )?;
    let signature = parse_hex_header(
        headers,
        crypto::SIG_HEADER,
        crypto::ML_DSA_65_SIGNATURE_HEX_LEN,
    )?;

    let fingerprint = crypto::fingerprint(&public_key);
    if state.policy.is_revoked(&fingerprint) {
        return Err(EnvelopeFailure::RevokedKey(fingerprint));
    }
    if !state.policy.is_key_allowed(&fingerprint) {
        return Err(EnvelopeFailure::KeyNotAllowed(fingerprint));
    }

    let now = crypto::unix_now().map_err(|_| EnvelopeFailure::ClockUnavailable)?;
    if !state.guard.timestamp_is_fresh(timestamp, now) {
        return Err(EnvelopeFailure::StaleTimestamp {
            skew_secs: now.abs_diff(timestamp),
        });
    }

    let method_owned = method.to_owned();
    let path_owned = path.to_owned();
    let query_owned = query.to_owned();
    let content_type_owned = content_type.to_owned();
    let verified = tokio::task::spawn_blocking(move || {
        let context = EnvelopeContext {
            method: &method_owned,
            path: &path_owned,
            query: &query_owned,
            content_type: &content_type_owned,
            timestamp,
            nonce: &nonce_canonical,
            body: &body,
        };
        crypto::verify_signature(&public_key, &context, &signature)
    })
    .await
    .map_err(|_| EnvelopeFailure::InvalidSignature)?;
    verified.map_err(|_| EnvelopeFailure::InvalidSignature)?;

    let recorded = if state.guard.is_persistent() {
        let guard = Arc::clone(&state.guard);
        tokio::task::spawn_blocking(move || guard.record_nonce(nonce, now))
            .await
            .map_err(|_| EnvelopeFailure::ReplayState {
                reason: ReplayReason::Persistence,
                detail: "replay task failed".to_string(),
            })?
    } else {
        state.guard.record_nonce(nonce, now)
    };
    recorded.map_err(|error| match error {
        ReplayError::DuplicateNonce => EnvelopeFailure::Replay,
        ReplayError::CacheExhausted => EnvelopeFailure::ReplayState {
            reason: ReplayReason::CacheExhausted,
            detail: "cache is full".to_string(),
        },
        ReplayError::Poisoned => EnvelopeFailure::ReplayState {
            reason: ReplayReason::Poisoned,
            detail: "cache lock is poisoned".to_string(),
        },
        ReplayError::Persistence(detail) => EnvelopeFailure::ReplayState {
            reason: ReplayReason::Persistence,
            detail,
        },
    })?;

    Ok(())
}

/// Extract the JSON-RPC `method` field from a buffered body and check it
/// against `allowed_methods`. Returns `Some(detail)` to deny, `None` to allow.
pub(super) fn check_jsonrpc_method(
    policy: &crate::policy::Policy,
    body: &axum::body::Bytes,
) -> Option<String> {
    let value: serde_json::Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return Some("reason=body_not_json".to_string()),
    };
    if value.is_array() {
        return Some("reason=batch_not_supported".to_string());
    }
    let method = match value.get("method").and_then(|m| m.as_str()) {
        Some(m) => m,
        None => return Some("reason=method_missing_or_not_string".to_string()),
    };
    if policy.is_method_allowed(method) {
        None
    } else {
        Some(format!("method={method}"))
    }
}
