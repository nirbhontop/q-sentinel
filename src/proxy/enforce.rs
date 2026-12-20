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
        /// Set when the proxy clock is behind its replay high-water mark by
        /// more than the window (clock rollback), so nothing can be fresh.
        clock_behind_secs: Option<u64>,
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
            Self::StaleTimestamp {
                skew_secs,
                clock_behind_secs,
            } => (
                "timestamp_out_of_window",
                match clock_behind_secs {
                    Some(behind) => format!("skew_secs={skew_secs} clock_behind_secs={behind}"),
                    None => format!("skew_secs={skew_secs}"),
                },
            ),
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

/// Verify the envelope and return the signer's key fingerprint.
pub(super) async fn verify_envelope(
    state: &ProxyState,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    query: &str,
    body: Bytes,
) -> Result<String, EnvelopeFailure> {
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
            clock_behind_secs: state.guard.clock_behind(now),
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
        tokio::task::spawn_blocking(move || guard.record_nonce(nonce, timestamp, now))
            .await
            .map_err(|_| EnvelopeFailure::ReplayState {
                reason: ReplayReason::Persistence,
                detail: "replay task failed".to_string(),
            })?
    } else {
        state.guard.record_nonce(nonce, timestamp, now)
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

    Ok(fingerprint)
}

/// A request body rejected by JSON-RPC parsing or authorization.
pub(super) enum JsonRpcDenial {
    /// Not a strict, unambiguous JSON-RPC 2.0 request.
    Malformed(String),
    /// Parsed, but the method is not authorized for this signer.
    Method(String),
    /// Parsed, but the `tools/call` tool is not authorized for this signer.
    Tool(String),
}

/// True for `application/json`, optionally with `charset=utf-8`. Any other
/// media type, or another charset, could make the upstream decode the bytes
/// differently from the authorization parse.
pub(super) fn is_json_content_type(value: &str) -> bool {
    let mut parts = value.split(';');
    let media = parts.next().unwrap_or("").trim();
    if !media.eq_ignore_ascii_case("application/json") {
        return false;
    }
    parts.all(|param| {
        let Some((name, value)) = param.split_once('=') else {
            return false;
        };
        name.trim().eq_ignore_ascii_case("charset")
            && value.trim().trim_matches('"').eq_ignore_ascii_case("utf-8")
    })
}

/// Parse the body strictly and authorize it for `fingerprint`.
pub(super) fn authorize_jsonrpc(
    policy: &crate::policy::Policy,
    fingerprint: Option<&str>,
    body: &Bytes,
) -> Result<(), JsonRpcDenial> {
    let request = crate::jsonrpc::parse_request(body)
        .map_err(|error| JsonRpcDenial::Malformed(error.reason()))?;
    policy
        .authorize(fingerprint, &request.method, request.tool.as_deref())
        .map(|_| ())
        .map_err(|denial| match denial {
            crate::policy::AuthzDenial::Method { .. } => JsonRpcDenial::Method(denial.detail()),
            crate::policy::AuthzDenial::Tool { .. } => JsonRpcDenial::Tool(denial.detail()),
        })
}
