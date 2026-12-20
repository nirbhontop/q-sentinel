use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use rustls::ClientConfig;
use tokio::sync::Semaphore;

use crate::audit::AuditLog;
use crate::crypto::ReplayGuard;
use crate::policy::Policy;

use super::upstream::{Upstream, UpstreamPool};

pub(super) const OUTCOMES: [&str; 17] = [
    "ok",
    "policy_override",
    "sig_failure",
    "replay",
    "revoked",
    "downgrade",
    "upstream_error",
    "body_too_large",
    "method_not_allowed",
    "replay_error",
    "path_not_allowed",
    "header_too_large",
    "bad_framing",
    "concurrency_limit",
    "stream_capacity",
    "jsonrpc_method_denied",
    "jsonrpc_tool_denied",
];

pub(super) const SIG_REASONS: [&str; 7] = [
    "missing_headers",
    "malformed_headers",
    "stale_timestamp",
    "invalid_signature",
    "revoked_key",
    "key_not_allowed",
    "unsupported_version",
];

pub(super) const REPLAY_ERROR_REASONS: [&str; 3] = ["cache_exhausted", "persistence", "poisoned"];

pub(super) const STREAM_ABORT_REASONS: [&str; 6] = [
    "byte_cap",
    "chunk_timeout",
    "duration_cap",
    "client_send_timeout",
    "client_cancelled",
    "read_error",
];

#[derive(Clone, Copy)]
pub(super) enum Outcome {
    Ok = 0,
    PolicyOverride = 1,
    SigFailure = 2,
    Replay = 3,
    Revoked = 4,
    Downgrade = 5,
    UpstreamError = 6,
    BodyTooLarge = 7,
    MethodNotAllowed = 8,
    ReplayError = 9,
    PathNotAllowed = 10,
    HeaderTooLarge = 11,
    BadFraming = 12,
    ConcurrencyLimit = 13,
    StreamCapacity = 14,
    JsonRpcMethodDenied = 15,
    JsonRpcToolDenied = 16,
}

// Metrics index fixed label arrays by enum discriminant. These checks turn a
// variant added without its label into a compile error instead of a panic on
// the request path.
const _: () = assert!(Outcome::JsonRpcToolDenied as usize + 1 == OUTCOMES.len());
const _: () = assert!(SigReason::UnsupportedVersion as usize + 1 == SIG_REASONS.len());
const _: () = assert!(ReplayReason::Poisoned as usize + 1 == REPLAY_ERROR_REASONS.len());
const _: () = assert!(StreamAbort::ReadError as usize + 1 == STREAM_ABORT_REASONS.len());

#[derive(Clone, Copy)]
pub(super) enum SigReason {
    MissingHeaders = 0,
    MalformedHeaders = 1,
    StaleTimestamp = 2,
    InvalidSignature = 3,
    RevokedKey = 4,
    KeyNotAllowed = 5,
    UnsupportedVersion = 6,
}

#[derive(Clone, Copy)]
pub(super) enum ReplayReason {
    CacheExhausted = 0,
    Persistence = 1,
    Poisoned = 2,
}

#[derive(Clone, Copy)]
pub(super) enum StreamAbort {
    ByteCap = 0,
    ChunkTimeout = 1,
    DurationCap = 2,
    ClientSendTimeout = 3,
    ClientCancelled = 4,
    ReadError = 5,
}

#[derive(Default)]
pub(super) struct Metrics {
    pub(super) outcomes: [AtomicU64; OUTCOMES.len()],
    pub(super) sig_reasons: [AtomicU64; SIG_REASONS.len()],
    pub(super) replay_errors: [AtomicU64; REPLAY_ERROR_REASONS.len()],
    pub(super) stream_aborts: [AtomicU64; STREAM_ABORT_REASONS.len()],
    pub(super) downgrade_blocks: AtomicU64,
    pub(super) replay_blocks: AtomicU64,
    pub(super) pool_reused: AtomicU64,
    pub(super) audit_failures: AtomicU64,
}

impl Metrics {
    pub(super) fn inc_outcome(&self, outcome: Outcome) {
        self.outcomes[outcome as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn inc_sig(&self, reason: SigReason) {
        self.sig_reasons[reason as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn inc_downgrade(&self) {
        self.downgrade_blocks.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn inc_replay(&self) {
        self.replay_blocks.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn inc_replay_error(&self, reason: ReplayReason) {
        self.replay_errors[reason as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn inc_reused(&self) {
        self.pool_reused.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn inc_stream_abort(&self, reason: StreamAbort) {
        self.stream_aborts[reason as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn inc_audit_failure(&self) {
        self.audit_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Deterministic Prometheus text exposition: fixed labels, fixed order,
    /// zero-valued series always present.
    pub(super) fn render(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::new();
        out.push_str(
            "# HELP qsentinel_requests_total Proxy requests by outcome; stream aborts are counted separately.\n",
        );
        out.push_str("# TYPE qsentinel_requests_total counter\n");
        for (index, label) in OUTCOMES.iter().enumerate() {
            let _ = writeln!(
                out,
                "qsentinel_requests_total{{outcome=\"{label}\"}} {}",
                self.outcomes[index].load(Ordering::Relaxed)
            );
        }
        out.push_str("# HELP qsentinel_downgrade_blocks_total Blocked upstream downgrades.\n");
        out.push_str("# TYPE qsentinel_downgrade_blocks_total counter\n");
        let _ = writeln!(
            out,
            "qsentinel_downgrade_blocks_total{{reason=\"negotiated_group\"}} {}",
            self.downgrade_blocks.load(Ordering::Relaxed)
        );
        out.push_str("# HELP qsentinel_sig_failures_total Envelope failures by reason.\n");
        out.push_str("# TYPE qsentinel_sig_failures_total counter\n");
        for (index, label) in SIG_REASONS.iter().enumerate() {
            let _ = writeln!(
                out,
                "qsentinel_sig_failures_total{{reason=\"{label}\"}} {}",
                self.sig_reasons[index].load(Ordering::Relaxed)
            );
        }
        out.push_str("# HELP qsentinel_replay_blocks_total Rejected duplicate nonces.\n");
        out.push_str("# TYPE qsentinel_replay_blocks_total counter\n");
        let _ = writeln!(
            out,
            "qsentinel_replay_blocks_total {}",
            self.replay_blocks.load(Ordering::Relaxed)
        );
        out.push_str("# HELP qsentinel_replay_errors_total Replay cache and persistence errors.\n");
        out.push_str("# TYPE qsentinel_replay_errors_total counter\n");
        for (index, label) in REPLAY_ERROR_REASONS.iter().enumerate() {
            let _ = writeln!(
                out,
                "qsentinel_replay_errors_total{{reason=\"{label}\"}} {}",
                self.replay_errors[index].load(Ordering::Relaxed)
            );
        }
        out.push_str("# HELP qsentinel_stream_aborted_total Streaming relays aborted by reason.\n");
        out.push_str("# TYPE qsentinel_stream_aborted_total counter\n");
        for (index, label) in STREAM_ABORT_REASONS.iter().enumerate() {
            let _ = writeln!(
                out,
                "qsentinel_stream_aborted_total{{reason=\"{label}\"}} {}",
                self.stream_aborts[index].load(Ordering::Relaxed)
            );
        }
        out.push_str("# HELP qsentinel_audit_failures_total Audit writes that failed.\n");
        out.push_str("# TYPE qsentinel_audit_failures_total counter\n");
        let _ = writeln!(
            out,
            "qsentinel_audit_failures_total {}",
            self.audit_failures.load(Ordering::Relaxed)
        );
        out.push_str(
            "# HELP qsentinel_upstream_pool_reused_total Requests served on pooled connections.\n",
        );
        out.push_str("# TYPE qsentinel_upstream_pool_reused_total counter\n");
        let _ = writeln!(
            out,
            "qsentinel_upstream_pool_reused_total {}",
            self.pool_reused.load(Ordering::Relaxed)
        );
        out
    }
}

pub(super) struct ProxyState {
    pub(super) policy: Arc<Policy>,
    pub(super) audit: Arc<AuditLog>,
    pub(super) guard: Arc<ReplayGuard>,
    pub(super) tls: Arc<ClientConfig>,
    pub(super) upstream: Upstream,
    pub(super) pool: UpstreamPool,
    pub(super) metrics: Arc<Metrics>,
    pub(super) requests: Arc<Semaphore>,
    pub(super) streams: Arc<Semaphore>,
}

/// Runtime configuration assembled by the binary before the listener binds.
pub struct ProxyConfig {
    pub policy: Arc<Policy>,
    pub listen: std::net::SocketAddr,
    pub allow_remote_listen: bool,
    pub upstream: String,
    pub audit: Arc<AuditLog>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_render_is_deterministic_and_complete() {
        let metrics = Metrics::default();
        metrics.inc_outcome(Outcome::Ok);
        metrics.inc_replay();
        metrics.inc_reused();
        metrics.inc_downgrade();
        metrics.inc_sig(SigReason::InvalidSignature);
        metrics.inc_replay_error(ReplayReason::CacheExhausted);
        metrics.inc_stream_abort(StreamAbort::ByteCap);
        metrics.inc_audit_failure();
        let first = metrics.render();
        let second = metrics.render();
        assert_eq!(first, second);
        for line in [
            "qsentinel_requests_total{outcome=\"ok\"} 1",
            "qsentinel_requests_total{outcome=\"replay\"} 0",
            "qsentinel_requests_total{outcome=\"path_not_allowed\"} 0",
            "qsentinel_requests_total{outcome=\"bad_framing\"} 0",
            "qsentinel_requests_total{outcome=\"concurrency_limit\"} 0",
            "qsentinel_requests_total{outcome=\"stream_capacity\"} 0",
            "qsentinel_downgrade_blocks_total{reason=\"negotiated_group\"} 1",
            "qsentinel_sig_failures_total{reason=\"invalid_signature\"} 1",
            "qsentinel_sig_failures_total{reason=\"key_not_allowed\"} 0",
            "qsentinel_sig_failures_total{reason=\"unsupported_version\"} 0",
            "qsentinel_replay_blocks_total 1",
            "qsentinel_replay_errors_total{reason=\"cache_exhausted\"} 1",
            "qsentinel_replay_errors_total{reason=\"persistence\"} 0",
            "qsentinel_replay_errors_total{reason=\"poisoned\"} 0",
            "qsentinel_stream_aborted_total{reason=\"byte_cap\"} 1",
            "qsentinel_stream_aborted_total{reason=\"client_cancelled\"} 0",
            "qsentinel_audit_failures_total 1",
            "qsentinel_upstream_pool_reused_total 1",
        ] {
            assert!(first.contains(line), "missing metrics line: {line}");
        }
    }
}
