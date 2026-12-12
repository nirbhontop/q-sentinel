//! Enforcing local proxy for MCP JSON-RPC traffic.
//!
//! Request path:
//!
//! 1. Any policy-override header is rejected immediately.
//! 2. Request bodies larger than `max_body_bytes` are rejected from the
//!    `Content-Length` header before the payload is read.
//! 3. If `require_ml_dsa` is set, the ML-DSA-65 envelope is verified against
//!    the exact request bytes, the timestamp is checked against the replay
//!    window, the key fingerprint is checked against revocation and allowlist
//!    policy, and the nonce is checked for replay.
//! 4. An upstream connection is taken from the bounded pool, or a new TLS 1.3
//!    connection is established. New connections must negotiate
//!    `X25519MLKEM768` when `allow_classical_fallback` is false. Pooled
//!    connections carry the group they negotiated at establishment and are
//!    re-checked before reuse.
//! 5. The request is forwarded. Streaming responses are relayed chunk by chunk
//!    under a byte ceiling and an idle timeout; non-streaming responses are
//!    buffered up to `max_body_bytes`.
//!
//! Every rejection is written to the hash-chained audit log. Counters are
//! exposed on `GET /metrics` in Prometheus text format.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE, HOST, TRANSFER_ENCODING};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use axum::routing::get;
use axum::Router;
use http_body::Body as HttpBody;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde_json::json;
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use tokio_stream::wrappers::ReceiverStream;

use crate::audit::AuditLog;
use crate::crypto::{self, ReplayError, ReplayGuard};
use crate::policy::{find_policy_override, is_override_header, Policy};

/// Total time allowed for one upstream round trip.
pub const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);
/// The only accepted hybrid group when classical fallback is disabled.
pub const REQUIRED_PQC_GROUP: &str = "X25519MLKEM768";
/// Backpressure buffer for relayed streaming chunks.
pub const STREAM_CHANNEL_CAPACITY: usize = 16;

const OUTCOMES: [&str; 10] = [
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
];

const SIG_REASONS: [&str; 6] = [
    "missing_headers",
    "malformed_headers",
    "stale_timestamp",
    "invalid_signature",
    "revoked_key",
    "key_not_allowed",
];

const REPLAY_ERROR_REASONS: [&str; 3] = ["cache_exhausted", "persistence", "poisoned"];

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("invalid upstream URL: {0}")]
    InvalidUpstream(String),
    #[error("failed to read upstream CA bundle {path}: {source}")]
    CaRead {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("upstream CA bundle {0} contains no certificates")]
    EmptyCa(std::path::PathBuf),
    #[error("upstream CA certificate is invalid: {0}")]
    CaParse(#[from] rustls::Error),
    #[error("TLS client configuration failed: {0}")]
    TlsConfig(String),
    #[error("replay state failed to initialize: {0}")]
    ReplayState(String),
    #[error("failed to bind listener: {0}")]
    Bind(#[from] std::io::Error),
    #[error("server error: {0}")]
    Serve(std::io::Error),
}

#[derive(Clone, Copy)]
enum Outcome {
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
}

#[derive(Clone, Copy)]
enum SigReason {
    MissingHeaders = 0,
    MalformedHeaders = 1,
    StaleTimestamp = 2,
    InvalidSignature = 3,
    RevokedKey = 4,
    KeyNotAllowed = 5,
}

#[derive(Clone, Copy)]
enum ReplayReason {
    CacheExhausted = 0,
    Persistence = 1,
    Poisoned = 2,
}

#[derive(Default)]
struct Metrics {
    outcomes: [AtomicU64; OUTCOMES.len()],
    sig_reasons: [AtomicU64; SIG_REASONS.len()],
    replay_errors: [AtomicU64; REPLAY_ERROR_REASONS.len()],
    downgrade_blocks: AtomicU64,
    replay_blocks: AtomicU64,
    pool_reused: AtomicU64,
}

impl Metrics {
    fn inc_outcome(&self, outcome: Outcome) {
        self.outcomes[outcome as usize].fetch_add(1, Ordering::Relaxed);
    }

    fn inc_sig(&self, reason: SigReason) {
        self.sig_reasons[reason as usize].fetch_add(1, Ordering::Relaxed);
    }

    fn inc_downgrade(&self) {
        self.downgrade_blocks.fetch_add(1, Ordering::Relaxed);
    }

    fn inc_replay(&self) {
        self.replay_blocks.fetch_add(1, Ordering::Relaxed);
    }

    fn inc_replay_error(&self, reason: ReplayReason) {
        self.replay_errors[reason as usize].fetch_add(1, Ordering::Relaxed);
    }

    fn inc_reused(&self) {
        self.pool_reused.fetch_add(1, Ordering::Relaxed);
    }

    /// Deterministic Prometheus text exposition: fixed labels, fixed order,
    /// zero-valued series always present.
    fn render(&self) -> String {
        let mut out = String::new();
        out.push_str("# HELP qsentinel_requests_total Proxy requests by terminal outcome.\n");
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

/// Parsed `https://host[:port][/base-path]` upstream target.
#[derive(Clone)]
pub struct Upstream {
    addrs: Vec<SocketAddr>,
    tls_name: ServerName<'static>,
    base_path: String,
    authority: String,
    display: String,
}

impl Upstream {
    pub fn parse(url: &str) -> Result<Self, ProxyError> {
        let rest = url.strip_prefix("https://").ok_or_else(|| {
            ProxyError::InvalidUpstream("upstream must use an https:// URL".into())
        })?;
        if rest.is_empty() {
            return Err(ProxyError::InvalidUpstream("missing host".into()));
        }
        if rest.contains('@') {
            return Err(ProxyError::InvalidUpstream(
                "userinfo is not allowed in the upstream URL".into(),
            ));
        }

        let (authority, path) = match rest.find('/') {
            Some(index) => (&rest[..index], &rest[index..]),
            None => (rest, ""),
        };
        if authority.is_empty() {
            return Err(ProxyError::InvalidUpstream("missing host".into()));
        }

        let (host, port) = split_host_port(authority)?;
        if host.is_empty() {
            return Err(ProxyError::InvalidUpstream("missing host".into()));
        }
        if port == 0 {
            return Err(ProxyError::InvalidUpstream("port 0 is not usable".into()));
        }

        let tls_name = ServerName::try_from(host.clone()).map_err(|_| {
            ProxyError::InvalidUpstream(format!("`{host}` is not a valid TLS server name"))
        })?;
        let base_path = path.trim_end_matches('/').to_string();

        // Resolve once at startup. Per-request DNS would add latency and let a
        // resolver change the destination behind the operator's back.
        let addrs: Vec<SocketAddr> = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|error| {
                ProxyError::InvalidUpstream(format!("could not resolve {host}:{port}: {error}"))
            })?
            .collect();
        if addrs.is_empty() {
            return Err(ProxyError::InvalidUpstream(format!(
                "no addresses resolved for {host}:{port}"
            )));
        }

        Ok(Self {
            addrs,
            tls_name,
            base_path,
            authority: authority.to_string(),
            display: url.to_string(),
        })
    }

    fn request_path(&self, uri: &Uri) -> String {
        let path_and_query = uri
            .path_and_query()
            .map(|value| value.as_str())
            .unwrap_or("/");
        format!("{}{}", self.base_path, path_and_query)
    }

    pub fn display(&self) -> &str {
        &self.display
    }

    pub fn authority(&self) -> &str {
        &self.authority
    }
}

fn split_host_port(authority: &str) -> Result<(String, u16), ProxyError> {
    if let Some(inner) = authority.strip_prefix('[') {
        let end = inner
            .find(']')
            .ok_or_else(|| ProxyError::InvalidUpstream("unterminated IPv6 literal".into()))?;
        let host = &inner[..end];
        let remainder = &inner[end + 1..];
        let port = if remainder.is_empty() {
            443
        } else if let Some(port) = remainder.strip_prefix(':') {
            parse_port(port)?
        } else {
            return Err(ProxyError::InvalidUpstream(
                "unexpected characters after IPv6 literal".into(),
            ));
        };
        return Ok((host.to_string(), port));
    }

    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => Ok((host.to_string(), parse_port(port)?)),
        Some(_) => Err(ProxyError::InvalidUpstream(
            "IPv6 literals must be written in brackets".into(),
        )),
        None => Ok((authority.to_string(), 443)),
    }
}

fn parse_port(raw: &str) -> Result<u16, ProxyError> {
    raw.parse::<u16>()
        .map_err(|_| ProxyError::InvalidUpstream(format!("`{raw}` is not a valid port")))
}

struct PooledConn {
    sender: http1::SendRequest<Full<Bytes>>,
    negotiated_group: String,
    last_used: Instant,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for PooledConn {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Bounded idle pool for one upstream authority + policy digest. Connections
/// are only ever held idle here after a complete response has been read.
struct UpstreamPool {
    key: String,
    max_idle: usize,
    idle_timeout: Duration,
    idle: Mutex<VecDeque<PooledConn>>,
}

impl UpstreamPool {
    fn new(key: String, max_idle: usize, idle_timeout: Duration) -> Self {
        Self {
            key,
            max_idle,
            idle_timeout,
            idle: Mutex::new(VecDeque::new()),
        }
    }

    fn key(&self) -> &str {
        &self.key
    }

    fn acquire(&self) -> Option<PooledConn> {
        let mut idle = self.idle.lock().ok()?;
        let now = Instant::now();
        while let Some(conn) = idle.pop_front() {
            let fresh = now.saturating_duration_since(conn.last_used) <= self.idle_timeout;
            if fresh && !conn.sender.is_closed() {
                return Some(conn);
            }
        }
        None
    }

    fn release(&self, mut conn: PooledConn) {
        if self.max_idle == 0 || conn.sender.is_closed() {
            return;
        }
        let Ok(mut idle) = self.idle.lock() else {
            return;
        };
        let now = Instant::now();
        while let Some(front) = idle.front() {
            if now.saturating_duration_since(front.last_used) > self.idle_timeout {
                idle.pop_front();
            } else {
                break;
            }
        }
        if idle.len() >= self.max_idle {
            idle.pop_front();
        }
        conn.last_used = now;
        idle.push_back(conn);
    }
}

struct ProxyState {
    policy: Arc<Policy>,
    audit: Arc<AuditLog>,
    guard: ReplayGuard,
    tls: Arc<ClientConfig>,
    upstream: Upstream,
    pool: UpstreamPool,
    metrics: Metrics,
}

/// Runtime configuration assembled by the binary before the listener binds.
pub struct ProxyConfig {
    pub policy: Arc<Policy>,
    pub listen: SocketAddr,
    pub upstream: String,
    pub audit: Arc<AuditLog>,
}

/// Build the upstream TLS client. TLS 1.3 only; Mozilla roots plus an optional
/// operator-supplied CA bundle from the policy.
pub fn build_client_config(policy: &Policy) -> Result<Arc<ClientConfig>, ProxyError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if let Some(path) = policy.upstream_ca_pem() {
        let pem = std::fs::read(path).map_err(|source| ProxyError::CaRead {
            path: path.to_path_buf(),
            source,
        })?;
        let mut added = 0usize;
        for certificate in rustls_pemfile::certs(&mut std::io::BufReader::new(pem.as_slice())) {
            let certificate = certificate
                .map_err(|error| ProxyError::CaParse(rustls::Error::General(error.to_string())))?;
            roots.add(certificate)?;
            added += 1;
        }
        if added == 0 {
            return Err(ProxyError::EmptyCa(path.to_path_buf()));
        }
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| ProxyError::TlsConfig(error.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Run the proxy until Ctrl-C.
pub async fn run(config: ProxyConfig) -> Result<(), ProxyError> {
    let upstream = Upstream::parse(&config.upstream)?;
    let tls = build_client_config(&config.policy)?;
    let guard = ReplayGuard::open(
        config.policy.replay_window_secs(),
        config.policy.max_replay_entries(),
        config.policy.replay_state_path(),
    )
    .map_err(|error| ProxyError::ReplayState(error.to_string()))?;

    let pool = UpstreamPool::new(
        format!("{}|{}", upstream.authority(), config.policy.sha3_hex()),
        config.policy.max_idle_per_host(),
        Duration::from_secs(config.policy.idle_timeout_secs()),
    );

    let state = Arc::new(ProxyState {
        policy: Arc::clone(&config.policy),
        audit: config.audit,
        guard,
        tls,
        upstream,
        pool,
        metrics: Metrics::default(),
    });

    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics_handler))
        .fallback(proxy_handler)
        .with_state(Arc::clone(&state));

    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    let local = listener.local_addr()?;
    println!("q-sentinel listening on http://{local}");
    println!(
        "q-sentinel upstream={} policy_sha3={} require_ml_dsa={} allow_classical_fallback={} pool_key={}",
        state.upstream.display(),
        state.policy.sha3_hex(),
        state.policy.require_ml_dsa(),
        state.policy.allow_classical_fallback(),
        state.pool.key(),
    );
    use std::io::Write as _;
    let _ = std::io::stdout().flush();

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(ProxyError::Serve)
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

async fn healthz(State(state): State<Arc<ProxyState>>) -> Response<Body> {
    json_response(
        StatusCode::OK,
        &json!({
            "status": "ok",
            "service": "q-sentinel",
            "version": env!("CARGO_PKG_VERSION"),
            "policy_sha3": state.policy.sha3_hex(),
            "require_ml_dsa": state.policy.require_ml_dsa(),
            "allow_classical_fallback": state.policy.allow_classical_fallback(),
            "upstream": state.upstream.display(),
            "pool_key": state.pool.key(),
        }),
    )
}

async fn metrics_handler(State(state): State<Arc<ProxyState>>) -> Response<Body> {
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")
        .body(Body::from(state.metrics.render()))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

async fn proxy_handler(
    State(state): State<Arc<ProxyState>>,
    request: Request<Body>,
) -> Response<Body> {
    if request.method() != Method::POST {
        state.metrics.inc_outcome(Outcome::MethodNotAllowed);
        return json_response(
            StatusCode::METHOD_NOT_ALLOWED,
            &json!({"error": "q_sentinel_method_not_allowed"}),
        );
    }

    // Policy override attempts never reach verification or forwarding.
    if let Some(name) = find_policy_override(request.headers()) {
        return block(
            &state,
            StatusCode::FORBIDDEN,
            Outcome::PolicyOverride,
            "policy_override_attempt",
            &format!("header={name}"),
        );
    }

    let body_limit = state.policy.max_body_bytes();
    let (parts, body) = request.into_parts();

    // Reject oversized stated bodies before reading the payload at all.
    if let Some(length) = parts
        .headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
    {
        if length > body_limit as u64 {
            return block(
                &state,
                StatusCode::PAYLOAD_TOO_LARGE,
                Outcome::BodyTooLarge,
                "request_body_rejected",
                &format!("reason=content_length limit={body_limit}"),
            );
        }
    }

    let body = match axum::body::to_bytes(body, body_limit).await {
        Ok(body) => body,
        Err(_) => {
            return block(
                &state,
                StatusCode::PAYLOAD_TOO_LARGE,
                Outcome::BodyTooLarge,
                "request_body_rejected",
                &format!("reason=stream_limit limit={body_limit}"),
            )
        }
    };

    if state.policy.require_ml_dsa() {
        if let Err(failure) = verify_envelope(&state, &parts.headers, &body) {
            let (event, detail) = failure.audit_fields();
            failure.record(&state.metrics);
            return block(&state, failure.status(), failure.outcome(), event, &detail);
        }
    }

    match tokio::time::timeout(UPSTREAM_TIMEOUT, forward(&state, &parts, body)).await {
        Ok(Ok(response)) => {
            state.metrics.inc_outcome(Outcome::Ok);
            response
        }
        Ok(Err(ForwardFailure::Downgrade { negotiated })) => {
            state.metrics.inc_downgrade();
            block(
                &state,
                StatusCode::BAD_GATEWAY,
                Outcome::Downgrade,
                "tls_downgrade_blocked",
                &format!("negotiated={negotiated}"),
            )
        }
        Ok(Err(ForwardFailure::Transport(code))) => block(
            &state,
            StatusCode::BAD_GATEWAY,
            Outcome::UpstreamError,
            "upstream_error",
            &code,
        ),
        Err(_) => block(
            &state,
            StatusCode::BAD_GATEWAY,
            Outcome::UpstreamError,
            "upstream_error",
            "timeout=30s",
        ),
    }
}

enum EnvelopeFailure {
    MissingHeader(&'static str),
    MalformedHeader(&'static str),
    StaleTimestamp {
        skew_secs: u64,
    },
    RevokedKey(String),
    KeyNotAllowed(String),
    InvalidSignature,
    Replay,
    ReplayState {
        reason: ReplayReason,
        detail: String,
    },
}

impl EnvelopeFailure {
    fn audit_fields(&self) -> (&'static str, String) {
        match self {
            Self::MissingHeader(name) => ("envelope_headers_missing", format!("header={name}")),
            Self::MalformedHeader(name) => ("envelope_headers_malformed", format!("header={name}")),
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
            Self::ReplayState { reason, detail } => (
                "replay_state_error",
                format!(
                    "reason={} detail={detail}",
                    REPLAY_ERROR_REASONS[*reason as usize]
                ),
            ),
        }
    }

    fn outcome(&self) -> Outcome {
        match self {
            Self::RevokedKey(_) => Outcome::Revoked,
            Self::Replay => Outcome::Replay,
            Self::ReplayState { .. } => Outcome::ReplayError,
            _ => Outcome::SigFailure,
        }
    }

    fn status(&self) -> StatusCode {
        match self {
            Self::ReplayState { .. } => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::FORBIDDEN,
        }
    }

    fn record(&self, metrics: &Metrics) {
        match self {
            Self::MissingHeader(_) => metrics.inc_sig(SigReason::MissingHeaders),
            Self::MalformedHeader(_) => metrics.inc_sig(SigReason::MalformedHeaders),
            Self::StaleTimestamp { .. } => metrics.inc_sig(SigReason::StaleTimestamp),
            Self::RevokedKey(_) => metrics.inc_sig(SigReason::RevokedKey),
            Self::KeyNotAllowed(_) => metrics.inc_sig(SigReason::KeyNotAllowed),
            Self::InvalidSignature => metrics.inc_sig(SigReason::InvalidSignature),
            Self::Replay => metrics.inc_replay(),
            Self::ReplayState { reason, .. } => metrics.inc_replay_error(*reason),
        }
    }
}

fn header_value<'a>(
    headers: &'a HeaderMap,
    name: &'static str,
) -> Result<&'a str, EnvelopeFailure> {
    headers
        .get(name)
        .ok_or(EnvelopeFailure::MissingHeader(name))?
        .to_str()
        .map_err(|_| EnvelopeFailure::MalformedHeader(name))
}

fn verify_envelope(
    state: &ProxyState,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(), EnvelopeFailure> {
    let public_key_hex = header_value(headers, crypto::PUBKEY_HEADER)?;
    let signature_hex = header_value(headers, crypto::SIG_HEADER)?;
    let timestamp_raw = header_value(headers, crypto::TIMESTAMP_HEADER)?;
    let nonce_raw = header_value(headers, crypto::NONCE_HEADER)?;

    let timestamp: u64 = timestamp_raw
        .parse()
        .map_err(|_| EnvelopeFailure::MalformedHeader(crypto::TIMESTAMP_HEADER))?;
    let nonce_bytes = hex::decode(nonce_raw)
        .map_err(|_| EnvelopeFailure::MalformedHeader(crypto::NONCE_HEADER))?;
    let nonce: [u8; crypto::NONCE_LEN] = nonce_bytes
        .as_slice()
        .try_into()
        .map_err(|_| EnvelopeFailure::MalformedHeader(crypto::NONCE_HEADER))?;
    let nonce_canonical = hex::encode(nonce);

    let now = crypto::unix_now();
    if !state.guard.timestamp_is_fresh(timestamp, now) {
        return Err(EnvelopeFailure::StaleTimestamp {
            skew_secs: now.abs_diff(timestamp),
        });
    }

    let public_key = hex::decode(public_key_hex)
        .map_err(|_| EnvelopeFailure::MalformedHeader(crypto::PUBKEY_HEADER))?;
    let signature = hex::decode(signature_hex)
        .map_err(|_| EnvelopeFailure::MalformedHeader(crypto::SIG_HEADER))?;

    let fingerprint = crypto::fingerprint(&public_key);
    if state.policy.is_revoked(&fingerprint) {
        return Err(EnvelopeFailure::RevokedKey(fingerprint));
    }
    if !state.policy.is_key_allowed(&fingerprint) {
        return Err(EnvelopeFailure::KeyNotAllowed(fingerprint));
    }

    crypto::verify_signature(&public_key, timestamp, &nonce_canonical, body, &signature)
        .map_err(|_| EnvelopeFailure::InvalidSignature)?;

    state
        .guard
        .record_nonce(nonce, now)
        .map_err(|error| match error {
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

enum ForwardFailure {
    Downgrade { negotiated: String },
    Transport(String),
}

async fn connect_upstream(state: &ProxyState) -> Result<TcpStream, ForwardFailure> {
    for addr in &state.upstream.addrs {
        match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => {
                eprintln!("q-sentinel: upstream connect to {addr} failed: {error}");
            }
            Err(_) => {
                eprintln!("q-sentinel: upstream connect to {addr} timed out");
            }
        }
    }
    Err(ForwardFailure::Transport("connect_failed".to_string()))
}

fn group_is_allowed(state: &ProxyState, negotiated: &str) -> bool {
    state.policy.allow_classical_fallback() || negotiated == REQUIRED_PQC_GROUP
}

async fn establish(state: &ProxyState) -> Result<PooledConn, ForwardFailure> {
    let tcp = connect_upstream(state).await?;
    let _ = tcp.set_nodelay(true);

    let connector = TlsConnector::from(Arc::clone(&state.tls));
    let tls = connector
        .connect(state.upstream.tls_name.clone(), tcp)
        .await
        .map_err(|error| {
            eprintln!("q-sentinel: upstream TLS handshake failed: {error}");
            ForwardFailure::Transport("tls_handshake_failed".to_string())
        })?;

    let negotiated = tls
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(|group| format!("{:?}", group.name()))
        .unwrap_or_else(|| "none".to_string());

    if !group_is_allowed(state, &negotiated) {
        // Drop the socket without writing a single HTTP byte. The JSON-RPC
        // payload is never transmitted to a non-hybrid endpoint.
        return Err(ForwardFailure::Downgrade { negotiated });
    }

    let io = TokioIo::new(tls);
    let (sender, connection) = http1::handshake::<_, Full<Bytes>>(io)
        .await
        .map_err(|error| {
            eprintln!("q-sentinel: upstream HTTP handshake failed: {error}");
            ForwardFailure::Transport("http_handshake_failed".to_string())
        })?;
    let task = tokio::spawn(async move {
        let _ = connection.await;
    });

    Ok(PooledConn {
        sender,
        negotiated_group: negotiated,
        last_used: Instant::now(),
        task,
    })
}

/// Reuse an idle connection only if its recorded group still satisfies policy
/// and the connection is still open and ready. Otherwise open a new one.
async fn upstream_connection(state: &ProxyState) -> Result<(PooledConn, bool), ForwardFailure> {
    if let Some(mut conn) = state.pool.acquire() {
        if group_is_allowed(state, &conn.negotiated_group) && conn.sender.ready().await.is_ok() {
            return Ok((conn, true));
        }
    }
    Ok((establish(state).await?, false))
}

fn build_upstream_request(
    state: &ProxyState,
    parts: &axum::http::request::Parts,
    body: &Bytes,
) -> Result<Request<Full<Bytes>>, ForwardFailure> {
    let target = state.upstream.request_path(&parts.uri);
    let uri: Uri = target
        .parse()
        .map_err(|_| ForwardFailure::Transport("invalid_upstream_uri".to_string()))?;

    let mut builder = Request::builder().method(Method::POST).uri(uri);
    {
        let outbound = builder
            .headers_mut()
            .ok_or_else(|| ForwardFailure::Transport("request_build_failed".to_string()))?;
        for (name, value) in parts.headers.iter() {
            if name == HOST
                || name == CONTENT_LENGTH
                || is_hop_by_hop(name)
                || is_override_header(name.as_str())
            {
                continue;
            }
            outbound.insert(name, value.clone());
        }
        outbound.insert(
            HOST,
            HeaderValue::from_str(&state.upstream.authority)
                .map_err(|_| ForwardFailure::Transport("invalid_host_header".to_string()))?,
        );
    }

    builder
        .body(Full::new(body.clone()))
        .map_err(|_| ForwardFailure::Transport("request_build_failed".to_string()))
}

async fn forward(
    state: &ProxyState,
    parts: &axum::http::request::Parts,
    body: Bytes,
) -> Result<Response<Body>, ForwardFailure> {
    let (mut conn, reused) = upstream_connection(state).await?;
    if reused {
        state.metrics.inc_reused();
    }

    let request = build_upstream_request(state, parts, &body)?;
    let (response, conn) = match conn.sender.send_request(request).await {
        Ok(response) => (response, conn),
        Err(error) => {
            eprintln!("q-sentinel: upstream request failed on pooled connection: {error}");
            if !reused {
                return Err(ForwardFailure::Transport(
                    "upstream_request_failed".to_string(),
                ));
            }
            // A peer may close an idle pooled socket between our readiness
            // check and the write. One retry on a freshly verified connection
            // removes that race without retrying a fresh-connection failure.
            drop(conn);
            let mut fresh = establish(state).await?;
            let retry = build_upstream_request(state, parts, &body)?;
            let response = fresh.sender.send_request(retry).await.map_err(|error| {
                eprintln!("q-sentinel: upstream retry on fresh connection failed: {error}");
                ForwardFailure::Transport("upstream_retry_failed".to_string())
            })?;
            (response, fresh)
        }
    };

    let status = response.status();
    let upstream_headers = response.headers().clone();
    let upstream_body = response.into_body();

    if is_streaming_response(&upstream_headers) {
        return Ok(streaming_response(
            state,
            status,
            upstream_headers,
            upstream_body,
            conn,
        ));
    }

    let collected = collect_capped(upstream_body, state.policy.max_body_bytes()).await?;
    state.pool.release(conn);

    let mut outbound = Response::builder().status(status);
    if let Some(out_headers) = outbound.headers_mut() {
        copy_response_headers(out_headers, &upstream_headers);
    }
    outbound
        .body(Body::from(collected))
        .map_err(|_| ForwardFailure::Transport("response_build_failed".to_string()))
}

fn is_streaming_response(headers: &HeaderMap) -> bool {
    let event_stream = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.to_ascii_lowercase().starts_with("text/event-stream"));
    let chunked = headers
        .get(TRANSFER_ENCODING)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"));
    event_stream || chunked
}

fn streaming_response(
    state: &ProxyState,
    status: StatusCode,
    headers: HeaderMap,
    upstream_body: hyper::body::Incoming,
    conn: PooledConn,
) -> Response<Body> {
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(STREAM_CHANNEL_CAPACITY);
    let audit = Arc::clone(&state.audit);
    let limit = state.policy.max_stream_bytes();
    let chunk_timeout = Duration::from_secs(state.policy.stream_chunk_timeout_secs());

    tokio::spawn(async move {
        // Hold the connection for the lifetime of the stream. It is never
        // returned to the pool: a partially consumed response cannot be reused.
        let _conn = conn;
        let mut upstream_body = upstream_body;
        let mut relayed = 0usize;

        loop {
            match tokio::time::timeout(chunk_timeout, upstream_body.frame()).await {
                Err(_) => {
                    record_audit(
                        &audit,
                        "stream_aborted",
                        &format!(
                            "reason=chunk_timeout timeout_secs={}",
                            chunk_timeout.as_secs()
                        ),
                    );
                    break;
                }
                Ok(None) => break,
                Ok(Some(Err(error))) => {
                    record_audit(
                        &audit,
                        "stream_aborted",
                        &format!("reason=read_error detail={error}"),
                    );
                    break;
                }
                Ok(Some(Ok(frame))) => {
                    let Some(data) = frame.data_ref() else {
                        continue;
                    };
                    relayed = relayed.saturating_add(data.len());
                    if relayed > limit {
                        record_audit(
                            &audit,
                            "stream_aborted",
                            &format!("reason=byte_cap limit={limit}"),
                        );
                        break;
                    }
                    if tx.send(Ok(data.clone())).await.is_err() {
                        // Client disconnected; stop reading upstream.
                        break;
                    }
                }
            }
        }
    });

    let mut outbound = Response::builder().status(status);
    if let Some(out_headers) = outbound.headers_mut() {
        copy_response_headers(out_headers, &headers);
    }
    outbound
        .body(Body::from_stream(ReceiverStream::new(rx)))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

async fn collect_capped(
    mut body: hyper::body::Incoming,
    limit: usize,
) -> Result<Bytes, ForwardFailure> {
    if HttpBody::size_hint(&body)
        .upper()
        .is_some_and(|upper| upper > limit as u64)
    {
        return Err(ForwardFailure::Transport("response_too_large".to_string()));
    }

    let mut collected = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| {
            eprintln!("q-sentinel: upstream response read failed: {error}");
            ForwardFailure::Transport("response_read_failed".to_string())
        })?;
        if let Some(data) = frame.data_ref() {
            if collected.len().saturating_add(data.len()) > limit {
                return Err(ForwardFailure::Transport("response_too_large".to_string()));
            }
            collected.extend_from_slice(data);
        }
    }
    Ok(Bytes::from(collected))
}

fn copy_response_headers(out_headers: &mut HeaderMap, upstream_headers: &HeaderMap) {
    for (name, value) in upstream_headers.iter() {
        if is_hop_by_hop(name) || name == CONTENT_LENGTH {
            continue;
        }
        out_headers.insert(name, value.clone());
    }
    if !out_headers.contains_key(CONTENT_TYPE) {
        out_headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    }
}

fn record_audit(audit: &AuditLog, event: &str, detail: &str) {
    if let Err(error) = audit.record(event, detail) {
        eprintln!("q-sentinel: audit write failed: {error}");
    }
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    ) || name.as_str().starts_with("proxy-")
}

fn block(
    state: &ProxyState,
    status: StatusCode,
    outcome: Outcome,
    event: &str,
    detail: &str,
) -> Response<Body> {
    state.metrics.inc_outcome(outcome);
    record_audit(&state.audit, event, detail);
    json_response(
        status,
        &json!({
            "error": "q_sentinel_blocked",
            "event": event,
            "detail": detail,
        }),
    )
}

fn json_response(status: StatusCode, value: &serde_json::Value) -> Response<Body> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{\"error\":\"serialize\"}".to_vec());
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_parser_accepts_https_forms() {
        let plain = Upstream::parse("https://127.0.0.1").unwrap();
        assert_eq!(plain.addrs[0].port(), 443);
        assert_eq!(plain.base_path, "");
        assert_eq!(plain.authority, "127.0.0.1");

        let with_port = Upstream::parse("https://127.0.0.1:9443/base/").unwrap();
        assert_eq!(with_port.addrs[0].port(), 9443);
        assert_eq!(with_port.base_path, "/base");
        assert_eq!(with_port.authority, "127.0.0.1:9443");
        assert_eq!(
            with_port.request_path(&"/mcp?x=1".parse().unwrap()),
            "/base/mcp?x=1"
        );

        let ipv6 = Upstream::parse("https://[::1]:8443").unwrap();
        assert_eq!(ipv6.addrs[0].port(), 8443);
    }

    #[test]
    fn upstream_parser_rejects_insecure_or_malformed_urls() {
        assert!(Upstream::parse("http://mcp.example.com").is_err());
        assert!(Upstream::parse("https://").is_err());
        assert!(Upstream::parse("https://host:0").is_err());
        assert!(Upstream::parse("https://user:pass@host").is_err());
        assert!(Upstream::parse("https://host:bad").is_err());
    }

    #[test]
    fn policy_cannot_be_overridden_by_request_headers() {
        let mut headers = HeaderMap::new();
        assert!(find_policy_override(&headers).is_none());
        headers.insert(
            HeaderName::from_static("x-allow-classical"),
            HeaderValue::from_static("true"),
        );
        assert!(find_policy_override(&headers).is_some());
    }

    #[test]
    fn metrics_render_is_deterministic_and_complete() {
        let metrics = Metrics::default();
        metrics.inc_outcome(Outcome::Ok);
        metrics.inc_replay();
        metrics.inc_reused();
        metrics.inc_downgrade();
        metrics.inc_sig(SigReason::InvalidSignature);
        metrics.inc_replay_error(ReplayReason::CacheExhausted);
        let first = metrics.render();
        let second = metrics.render();
        assert_eq!(first, second);
        for line in [
            "qsentinel_requests_total{outcome=\"ok\"} 1",
            "qsentinel_requests_total{outcome=\"replay\"} 0",
            "qsentinel_downgrade_blocks_total{reason=\"negotiated_group\"} 1",
            "qsentinel_sig_failures_total{reason=\"invalid_signature\"} 1",
            "qsentinel_sig_failures_total{reason=\"key_not_allowed\"} 0",
            "qsentinel_replay_blocks_total 1",
            "qsentinel_replay_errors_total{reason=\"cache_exhausted\"} 1",
            "qsentinel_replay_errors_total{reason=\"persistence\"} 0",
            "qsentinel_replay_errors_total{reason=\"poisoned\"} 0",
            "qsentinel_upstream_pool_reused_total 1",
        ] {
            assert!(first.contains(line), "missing metrics line: {line}");
        }
    }

    #[test]
    fn streaming_detection_covers_sse_and_chunked() {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream; charset=utf-8"),
        );
        assert!(is_streaming_response(&headers));

        let mut headers = HeaderMap::new();
        headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        assert!(is_streaming_response(&headers));

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        assert!(!is_streaming_response(&headers));
    }
}
