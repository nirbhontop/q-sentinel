//! Enforcing local proxy for MCP JSON-RPC traffic.
//!
//! Request path:
//!
//! 1. Only `POST` reaches forwarding. Policy-override headers, oversized
//!    header blocks, ambiguous framing, and paths outside `allowed_paths` are
//!    rejected before a body is read.
//! 2. Request bodies larger than `max_body_bytes` are rejected from the
//!    `Content-Length` header before the payload is read, and the streamed
//!    read is capped independently.
//! 3. If `require_ml_dsa` is set, the ML-DSA-65 envelope v2 is verified over
//!    the canonical request (method, path, query, content-type, timestamp,
//!    nonce, exact body bytes). The key fingerprint is checked against
//!    revocation and allowlist policy, and the nonce is persisted before it is
//!    accepted.
//! 4. An upstream connection is taken from the bounded pool, or a new TLS 1.3
//!    connection is established. New connections must negotiate
//!    `X25519MLKEM768` when `allow_classical_fallback` is false. Pooled
//!    connections carry the group they negotiated at establishment and are
//!    re-checked before reuse. A failed send is never retried: once bytes may
//!    have left the proxy, execution is ambiguous and is reported as a
//!    controlled 502.
//! 5. The request is forwarded. Streaming responses are relayed chunk by chunk
//!    under a byte ceiling, an idle timeout, a lifetime ceiling, and a global
//!    concurrency limit; slow clients cannot hold an upstream connection open
//!    forever. Non-streaming responses are buffered up to `max_body_bytes`.
//!
//! Every rejection is written to the hash-chained audit log. If that write
//! fails, the rejection still counts, stderr reports it, and
//! `audit_fail_closed` decides whether the client sees the original rejection
//! or a 503. Counters are exposed on `GET /metrics` in Prometheus text format.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, State};
use axum::http::header::{CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, TRANSFER_ENCODING};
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
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio_rustls::TlsConnector;
use tokio_stream::wrappers::ReceiverStream;

use crate::audit::AuditLog;
use crate::crypto::{self, EnvelopeContext, ReplayError, ReplayGuard};
use crate::policy::{find_policy_override, is_override_header, Policy, MAX_HEADER_BYTES};

/// The only accepted hybrid group when classical fallback is disabled.
pub const REQUIRED_PQC_GROUP: &str = "X25519MLKEM768";
/// Backpressure buffer for relayed streaming chunks.
pub const STREAM_CHANNEL_CAPACITY: usize = 16;

const OUTCOMES: [&str; 16] = [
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
];

const SIG_REASONS: [&str; 7] = [
    "missing_headers",
    "malformed_headers",
    "stale_timestamp",
    "invalid_signature",
    "revoked_key",
    "key_not_allowed",
    "unsupported_version",
];

const REPLAY_ERROR_REASONS: [&str; 3] = ["cache_exhausted", "persistence", "poisoned"];

const STREAM_ABORT_REASONS: [&str; 6] = [
    "byte_cap",
    "chunk_timeout",
    "duration_cap",
    "client_send_timeout",
    "client_cancelled",
    "read_error",
];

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
    #[error(
        "refusing to listen on non-loopback address {0} without explicit remote-listen opt-in"
    )]
    RemoteListenRefused(SocketAddr),
    #[error("failed to bind listener: {0}")]
    Bind(#[from] std::io::Error),
    #[error("server error: {0}")]
    Serve(std::io::Error),
}

/// Refuse a non-loopback listener unless the operator opted in. The incoming
/// listener is plain HTTP; this helper only gates exposure, it cannot encrypt.
pub fn validate_listen(listen: SocketAddr, allow_remote: bool) -> Result<(), ProxyError> {
    if listen.ip().is_loopback() || allow_remote {
        Ok(())
    } else {
        Err(ProxyError::RemoteListenRefused(listen))
    }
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
    PathNotAllowed = 10,
    HeaderTooLarge = 11,
    BadFraming = 12,
    ConcurrencyLimit = 13,
    StreamCapacity = 14,
    JsonRpcMethodDenied = 15,
}

#[derive(Clone, Copy)]
enum SigReason {
    MissingHeaders = 0,
    MalformedHeaders = 1,
    StaleTimestamp = 2,
    InvalidSignature = 3,
    RevokedKey = 4,
    KeyNotAllowed = 5,
    UnsupportedVersion = 6,
}

#[derive(Clone, Copy)]
enum ReplayReason {
    CacheExhausted = 0,
    Persistence = 1,
    Poisoned = 2,
}

#[derive(Clone, Copy)]
enum StreamAbort {
    ByteCap = 0,
    ChunkTimeout = 1,
    DurationCap = 2,
    ClientSendTimeout = 3,
    ClientCancelled = 4,
    ReadError = 5,
}

#[derive(Default)]
struct Metrics {
    outcomes: [AtomicU64; OUTCOMES.len()],
    sig_reasons: [AtomicU64; SIG_REASONS.len()],
    replay_errors: [AtomicU64; REPLAY_ERROR_REASONS.len()],
    stream_aborts: [AtomicU64; STREAM_ABORT_REASONS.len()],
    downgrade_blocks: AtomicU64,
    replay_blocks: AtomicU64,
    pool_reused: AtomicU64,
    audit_failures: AtomicU64,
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

    fn inc_stream_abort(&self, reason: StreamAbort) {
        self.stream_aborts[reason as usize].fetch_add(1, Ordering::Relaxed);
    }

    fn inc_audit_failure(&self) {
        self.audit_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Deterministic Prometheus text exposition: fixed labels, fixed order,
    /// zero-valued series always present.
    fn render(&self) -> String {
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
    guard: Arc<ReplayGuard>,
    tls: Arc<ClientConfig>,
    upstream: Upstream,
    pool: UpstreamPool,
    metrics: Arc<Metrics>,
    requests: Arc<Semaphore>,
    streams: Arc<Semaphore>,
}

/// Runtime configuration assembled by the binary before the listener binds.
pub struct ProxyConfig {
    pub policy: Arc<Policy>,
    pub listen: SocketAddr,
    pub allow_remote_listen: bool,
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
    validate_listen(config.listen, config.allow_remote_listen)?;
    if !config.listen.ip().is_loopback() {
        eprintln!(
            "q-sentinel: WARNING: listening on plain HTTP at {} (non-loopback). \
             Client-to-proxy traffic is not encrypted and client identity is \
             unauthenticated unless an authenticating TLS terminator sits in front.",
            config.listen
        );
    }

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
        guard: Arc::new(guard),
        tls,
        upstream,
        pool,
        metrics: Arc::new(Metrics::default()),
        requests: Arc::new(Semaphore::new(config.policy.max_concurrent_requests())),
        streams: Arc::new(Semaphore::new(config.policy.max_concurrent_streams())),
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

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(ProxyError::Serve)
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

fn peer_is_privileged(state: &ProxyState, peer: SocketAddr) -> bool {
    peer.ip().is_loopback() || state.policy.allow_remote_health_metrics()
}

async fn healthz(
    State(state): State<Arc<ProxyState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response<Body> {
    if !peer_is_privileged(&state, peer) {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::empty())
            .unwrap_or_else(|_| Response::new(Body::empty()));
    }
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

async fn metrics_handler(
    State(state): State<Arc<ProxyState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response<Body> {
    if !peer_is_privileged(&state, peer) {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::empty())
            .unwrap_or_else(|_| Response::new(Body::empty()));
    }
    let mut rendered = state.metrics.render();
    let active = state
        .policy
        .max_concurrent_streams()
        .saturating_sub(state.streams.available_permits());
    let _ = writeln!(
        rendered,
        "# HELP qsentinel_active_streams Currently relaying streaming responses.\n\
         # TYPE qsentinel_active_streams gauge\n\
         qsentinel_active_streams {active}"
    );
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")
        .body(Body::from(rendered))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// Extract the JSON-RPC `method` field from a buffered body and check it
/// against `allowed_methods`. Returns `Some(detail)` to deny, `None` to allow.
///
/// We only check the top-level `method` string; batch JSON-RPC arrays (which
/// MCP does not use in practice) return a denial with reason `batch_not_supported`.
/// A body that is not JSON or has no `method` is denied; this keeps the check
/// conservative and consistent with the fail-closed invariant.
fn check_jsonrpc_method(state: &ProxyState, body: &axum::body::Bytes) -> Option<String> {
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
    if state.policy.is_method_allowed(method) {
        None
    } else {
        Some(format!("method={method}"))
    }
}

/// Structural framing checks that must run before the body is read. hyper
/// rejects some of these during parsing; repeating them here keeps the rule
/// explicit and catches anything that reaches the handler.
fn validate_request_framing(headers: &HeaderMap) -> Result<(), &'static str> {
    let content_lengths = headers.get_all(CONTENT_LENGTH).iter().count();
    if content_lengths > 1 {
        return Err("duplicate_content_length");
    }
    let transfer_encodings = headers.get_all(TRANSFER_ENCODING).iter().count();
    if transfer_encodings > 0 && content_lengths > 0 {
        return Err("content_length_and_transfer_encoding");
    }
    if transfer_encodings > 1 {
        return Err("multiple_transfer_encoding");
    }
    if transfer_encodings == 1 {
        let value = headers
            .get(TRANSFER_ENCODING)
            .and_then(|value| value.to_str().ok())
            .ok_or("malformed_transfer_encoding")?;
        if !value.eq_ignore_ascii_case("chunked") {
            return Err("unsupported_transfer_encoding");
        }
    }
    Ok(())
}

fn header_block_bytes(headers: &HeaderMap) -> usize {
    headers
        .iter()
        .map(|(name, value)| name.as_str().len() + value.as_bytes().len())
        .sum()
}

async fn proxy_handler(
    State(state): State<Arc<ProxyState>>,
    request: Request<Body>,
) -> Response<Body> {
    if request.method() != Method::POST {
        return block(
            &state,
            StatusCode::METHOD_NOT_ALLOWED,
            Outcome::MethodNotAllowed,
            "method_not_allowed",
            &format!("method={}", request.method()),
        )
        .await;
    }

    // Policy override attempts never reach verification or forwarding.
    if let Some(name) = find_policy_override(request.headers()) {
        return block(
            &state,
            StatusCode::FORBIDDEN,
            Outcome::PolicyOverride,
            "policy_override_attempt",
            &format!("header={name}"),
        )
        .await;
    }

    let header_bytes = header_block_bytes(request.headers());
    if header_bytes > MAX_HEADER_BYTES {
        return block(
            &state,
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            Outcome::HeaderTooLarge,
            "request_headers_rejected",
            &format!("reason=size bytes={header_bytes} limit={MAX_HEADER_BYTES}"),
        )
        .await;
    }

    if request.uri().authority().is_some() {
        return block(
            &state,
            StatusCode::BAD_REQUEST,
            Outcome::BadFraming,
            "request_framing_rejected",
            "reason=absolute_form_target",
        )
        .await;
    }

    if let Err(reason) = validate_request_framing(request.headers()) {
        return block(
            &state,
            StatusCode::BAD_REQUEST,
            Outcome::BadFraming,
            "request_framing_rejected",
            &format!("reason={reason}"),
        )
        .await;
    }

    let path = request.uri().path().to_string();
    if !state.policy.is_path_allowed(&path) {
        return block(
            &state,
            StatusCode::FORBIDDEN,
            Outcome::PathNotAllowed,
            "path_not_allowed",
            &format!("path={path}"),
        )
        .await;
    }

    let _permit = match Arc::clone(&state.requests).try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            return block(
                &state,
                StatusCode::TOO_MANY_REQUESTS,
                Outcome::ConcurrencyLimit,
                "concurrency_limit",
                "in_flight_requests",
            )
            .await
        }
    };

    let body_limit = state.policy.max_body_bytes();
    if let Some(value) = request.headers().get(CONTENT_LENGTH) {
        let length = value
            .to_str()
            .ok()
            .and_then(|text| text.parse::<u64>().ok())
            .ok_or("invalid_content_length");
        match length {
            Ok(length) if length > body_limit as u64 => {
                return block(
                    &state,
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Outcome::BodyTooLarge,
                    "request_body_rejected",
                    &format!("reason=content_length limit={body_limit}"),
                )
                .await
            }
            Ok(_) => {}
            Err(reason) => {
                return block(
                    &state,
                    StatusCode::BAD_REQUEST,
                    Outcome::BadFraming,
                    "request_framing_rejected",
                    &format!("reason={reason}"),
                )
                .await
            }
        }
    }

    let (parts, body) = request.into_parts();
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
            .await
        }
    };

    if state.policy.require_ml_dsa() {
        let verified = verify_envelope(
            &state,
            &parts.headers,
            parts.method.as_str(),
            parts.uri.path(),
            parts.uri.query().unwrap_or(""),
            body.clone(),
        )
        .await;
        if let Err(failure) = verified {
            let (event, detail) = failure.audit_fields();
            failure.record(&state.metrics);
            return block(&state, failure.status(), failure.outcome(), event, &detail).await;
        }
    }

    // After signature verification, enforce MCP method authorization.
    // The JSON-RPC `method` field is extracted from the already-buffered body;
    // a missing or non-string method field is rejected the same as a denied method.
    if let Some(denied) = check_jsonrpc_method(&state, &body) {
        return block(
            &state,
            StatusCode::FORBIDDEN,
            Outcome::JsonRpcMethodDenied,
            "jsonrpc_method_denied",
            &denied,
        )
        .await;
    }

    let request_timeout = Duration::from_secs(state.policy.request_timeout_secs());
    match tokio::time::timeout(request_timeout, forward(&state, &parts, body)).await {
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
            .await
        }
        Ok(Err(ForwardFailure::StreamCapacity)) => {
            block(
                &state,
                StatusCode::SERVICE_UNAVAILABLE,
                Outcome::StreamCapacity,
                "stream_capacity_exceeded",
                "max_concurrent_streams",
            )
            .await
        }
        Ok(Err(ForwardFailure::Transport(code))) => {
            block(
                &state,
                StatusCode::BAD_GATEWAY,
                Outcome::UpstreamError,
                "upstream_error",
                &code,
            )
            .await
        }
        Err(_) => {
            block(
                &state,
                StatusCode::BAD_GATEWAY,
                Outcome::UpstreamError,
                "upstream_error",
                &format!("reason=request_timeout secs={}", request_timeout.as_secs()),
            )
            .await
        }
    }
}

enum EnvelopeFailure {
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
            Self::UnsupportedVersion => metrics.inc_sig(SigReason::UnsupportedVersion),
            Self::StaleTimestamp { .. } => metrics.inc_sig(SigReason::StaleTimestamp),
            Self::RevokedKey(_) => metrics.inc_sig(SigReason::RevokedKey),
            Self::KeyNotAllowed(_) => metrics.inc_sig(SigReason::KeyNotAllowed),
            Self::InvalidSignature => metrics.inc_sig(SigReason::InvalidSignature),
            Self::Replay => metrics.inc_replay(),
            Self::ReplayState { reason, .. } => metrics.inc_replay_error(*reason),
        }
    }
}

/// Fetch exactly one value for a header. Duplicates are rejected rather than
/// silently picking one: the signed envelope binds a single canonical value.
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

async fn verify_envelope(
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
        // Only the lowercase canonical form is accepted on the wire.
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

    let now = crypto::unix_now();
    if !state.guard.timestamp_is_fresh(timestamp, now) {
        return Err(EnvelopeFailure::StaleTimestamp {
            skew_secs: now.abs_diff(timestamp),
        });
    }

    // Verification is CPU-bound; run it on the blocking pool so a burst of
    // signed requests cannot stall the async reactor. Concurrency is already
    // bounded by the request semaphore.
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

    // Persist before accept: record_nonce returns only after the WAL append has
    // been synced (when a state path is configured). On any error nothing is
    // inserted and the request fails closed.
    // With a WAL this fsyncs (group-committed), so keep it off the reactor.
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

enum ForwardFailure {
    Downgrade {
        negotiated: String,
    },
    /// The response is a stream but the global stream ceiling is already in
    /// use. The upstream response is dropped without being relayed.
    StreamCapacity,
    Transport(String),
}

fn connection_nominated(headers: &HeaderMap) -> Vec<String> {
    let mut names = Vec::new();
    for value in headers.get_all(CONNECTION).iter() {
        let Ok(value) = value.to_str() else {
            continue;
        };
        for token in value.split(',') {
            let token = token.trim().to_ascii_lowercase();
            if !token.is_empty() {
                names.push(token);
            }
        }
    }
    names
}

fn is_stripped_header(name: &HeaderName, nominated: &[String]) -> bool {
    is_hop_by_hop(name) || nominated.iter().any(|token| token == name.as_str())
}

async fn connect_upstream(state: &ProxyState) -> Result<TcpStream, ForwardFailure> {
    let timeout = Duration::from_secs(state.policy.connect_timeout_secs());
    for addr in &state.upstream.addrs {
        match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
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

    let nominated = connection_nominated(&parts.headers);
    let mut builder = Request::builder().method(Method::POST).uri(uri);
    {
        let outbound = builder
            .headers_mut()
            .ok_or_else(|| ForwardFailure::Transport("request_build_failed".to_string()))?;
        for (name, value) in parts.headers.iter() {
            if name == HOST
                || name == CONTENT_LENGTH
                || is_stripped_header(name, &nominated)
                || is_override_header(name.as_str())
            {
                continue;
            }
            outbound.append(name, value.clone());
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
            // Never retry. A send failure does not prove the upstream failed to
            // process the request: bytes may have reached it and only the
            // response path broke. Retrying could execute a JSON-RPC side
            // effect twice, so execution is reported as ambiguous instead.
            eprintln!(
                "q-sentinel: upstream send failed (reused={reused}); \
                 execution is ambiguous and will not be retried: {error}"
            );
            return Err(ForwardFailure::Transport("send_ambiguous".to_string()));
        }
    };

    let status = response.status();
    let upstream_headers = response.headers().clone();
    let upstream_body = response.into_body();

    if is_streaming_response(&upstream_headers) {
        let permit = match Arc::clone(&state.streams).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => return Err(ForwardFailure::StreamCapacity),
        };
        return Ok(streaming_response(
            state,
            status,
            upstream_headers,
            upstream_body,
            conn,
            permit,
        ));
    }

    let collected = collect_capped(state, upstream_body).await?;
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

fn audit_stream_abort(audit: &AuditLog, metrics: &Metrics, reason: StreamAbort, detail: &str) {
    metrics.inc_stream_abort(reason);
    let event_detail = format!("reason={} {detail}", STREAM_ABORT_REASONS[reason as usize]);
    if let Err(error) = audit.record("stream_aborted", &event_detail) {
        eprintln!("q-sentinel: audit write failed: {error}");
        metrics.inc_audit_failure();
    }
}

fn streaming_response(
    state: &ProxyState,
    status: StatusCode,
    headers: HeaderMap,
    upstream_body: hyper::body::Incoming,
    conn: PooledConn,
    permit: OwnedSemaphorePermit,
) -> Response<Body> {
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(STREAM_CHANNEL_CAPACITY);
    let audit = Arc::clone(&state.audit);
    let metrics = Arc::clone(&state.metrics);
    let limit = state.policy.max_stream_bytes();
    let chunk_timeout = Duration::from_secs(state.policy.stream_chunk_timeout_secs());
    let max_duration = Duration::from_secs(state.policy.max_stream_duration_secs());

    tokio::spawn(async move {
        // Hold the connection and the stream permit for the lifetime of the
        // relay. The connection is never returned to the pool: a partially
        // consumed response cannot be reused.
        let _conn = conn;
        let _permit = permit;
        let mut upstream_body = upstream_body;
        let mut relayed = 0usize;
        let started = Instant::now();

        loop {
            let elapsed = started.elapsed();
            if elapsed >= max_duration {
                audit_stream_abort(
                    &audit,
                    &metrics,
                    StreamAbort::DurationCap,
                    &format!("limit_secs={}", max_duration.as_secs()),
                );
                break;
            }
            let remaining = max_duration.saturating_sub(elapsed);
            let capped_by_lifetime = remaining <= chunk_timeout;
            let wait = if capped_by_lifetime {
                remaining
            } else {
                chunk_timeout
            };

            match tokio::time::timeout(wait, upstream_body.frame()).await {
                Err(_) => {
                    if capped_by_lifetime {
                        audit_stream_abort(
                            &audit,
                            &metrics,
                            StreamAbort::DurationCap,
                            &format!("limit_secs={}", max_duration.as_secs()),
                        );
                    } else {
                        audit_stream_abort(
                            &audit,
                            &metrics,
                            StreamAbort::ChunkTimeout,
                            &format!("timeout_secs={}", chunk_timeout.as_secs()),
                        );
                    }
                    break;
                }
                Ok(None) => break,
                Ok(Some(Err(error))) => {
                    audit_stream_abort(
                        &audit,
                        &metrics,
                        StreamAbort::ReadError,
                        &format!("detail={error}"),
                    );
                    break;
                }
                Ok(Some(Ok(frame))) => {
                    let Some(data) = frame.data_ref() else {
                        continue;
                    };
                    relayed = relayed.saturating_add(data.len());
                    if relayed > limit {
                        audit_stream_abort(
                            &audit,
                            &metrics,
                            StreamAbort::ByteCap,
                            &format!("limit={limit}"),
                        );
                        break;
                    }
                    match tokio::time::timeout(chunk_timeout, tx.send(Ok(data.clone()))).await {
                        Err(_) => {
                            audit_stream_abort(
                                &audit,
                                &metrics,
                                StreamAbort::ClientSendTimeout,
                                &format!("timeout_secs={}", chunk_timeout.as_secs()),
                            );
                            break;
                        }
                        Ok(Err(_)) => {
                            audit_stream_abort(
                                &audit,
                                &metrics,
                                StreamAbort::ClientCancelled,
                                "downstream_closed",
                            );
                            break;
                        }
                        Ok(Ok(())) => {}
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
    state: &ProxyState,
    mut body: hyper::body::Incoming,
) -> Result<Bytes, ForwardFailure> {
    let limit = state.policy.max_body_bytes();
    let frame_timeout = Duration::from_secs(state.policy.stream_chunk_timeout_secs());
    if HttpBody::size_hint(&body)
        .upper()
        .is_some_and(|upper| upper > limit as u64)
    {
        return Err(ForwardFailure::Transport("response_too_large".to_string()));
    }

    let mut collected = Vec::new();
    loop {
        match tokio::time::timeout(frame_timeout, body.frame()).await {
            Err(_) => {
                return Err(ForwardFailure::Transport(
                    "response_read_timeout".to_string(),
                ))
            }
            Ok(None) => break,
            Ok(Some(Err(error))) => {
                eprintln!("q-sentinel: upstream response read failed: {error}");
                return Err(ForwardFailure::Transport(
                    "response_read_failed".to_string(),
                ));
            }
            Ok(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    if collected.len().saturating_add(data.len()) > limit {
                        return Err(ForwardFailure::Transport("response_too_large".to_string()));
                    }
                    collected.extend_from_slice(data);
                }
            }
        }
    }
    Ok(Bytes::from(collected))
}

fn copy_response_headers(out_headers: &mut HeaderMap, upstream_headers: &HeaderMap) {
    let nominated = connection_nominated(upstream_headers);
    for (name, value) in upstream_headers.iter() {
        if name == CONTENT_LENGTH || is_stripped_header(name, &nominated) {
            continue;
        }
        // append, not insert: repeated headers such as Set-Cookie must survive.
        out_headers.append(name, value.clone());
    }
    if !out_headers.contains_key(CONTENT_TYPE) {
        out_headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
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

async fn block(
    state: &ProxyState,
    status: StatusCode,
    outcome: Outcome,
    event: &str,
    detail: &str,
) -> Response<Body> {
    state.metrics.inc_outcome(outcome);
    let payload = json!({
        "error": "q_sentinel_blocked",
        "event": event,
        "detail": detail,
    });
    // Group-committed fsync can block; keep it off the reactor.
    let audit = Arc::clone(&state.audit);
    let (event_owned, detail_owned) = (event.to_owned(), detail.to_owned());
    let result = tokio::task::spawn_blocking(move || audit.record(&event_owned, &detail_owned))
        .await
        .unwrap_or(Err(crate::audit::AuditError::Poisoned));
    match result {
        Ok(()) => json_response(status, &payload),
        Err(error) => {
            eprintln!("q-sentinel: audit write failed: {error}");
            state.metrics.inc_audit_failure();
            if state.policy.audit_fail_closed() {
                json_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({"error": "q_sentinel_audit_failure"}),
                )
            } else {
                json_response(status, &payload)
            }
        }
    }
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
    fn remote_listen_requires_explicit_opt_in() {
        let loopback: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let wildcard: SocketAddr = "0.0.0.0:8443".parse().unwrap();
        assert!(validate_listen(loopback, false).is_ok());
        assert!(validate_listen(wildcard, false).is_err());
        assert!(validate_listen(wildcard, true).is_ok());
    }

    #[test]
    fn framing_validator_rejects_smuggling_shapes() {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("5"));
        headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        assert_eq!(
            validate_request_framing(&headers),
            Err("content_length_and_transfer_encoding")
        );

        let mut headers = HeaderMap::new();
        headers.append(CONTENT_LENGTH, HeaderValue::from_static("5"));
        headers.append(CONTENT_LENGTH, HeaderValue::from_static("6"));
        assert_eq!(
            validate_request_framing(&headers),
            Err("duplicate_content_length")
        );

        let mut headers = HeaderMap::new();
        headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("gzip"));
        assert_eq!(
            validate_request_framing(&headers),
            Err("unsupported_transfer_encoding")
        );

        let mut headers = HeaderMap::new();
        headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        assert!(validate_request_framing(&headers).is_ok());
    }

    #[test]
    fn connection_nominated_headers_are_stripped() {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONNECTION,
            HeaderValue::from_static("X-Remove-Me, keep-alive"),
        );
        headers.append(
            HeaderName::from_static("x-remove-me"),
            HeaderValue::from_static("1"),
        );
        let nominated = connection_nominated(&headers);
        assert!(nominated.contains(&"x-remove-me".to_string()));
        assert!(is_stripped_header(
            &HeaderName::from_static("x-remove-me"),
            &nominated
        ));
        assert!(!is_stripped_header(
            &HeaderName::from_static("x-keep-me"),
            &nominated
        ));
    }

    #[test]
    fn duplicate_set_cookie_survives_response_copy() {
        let mut upstream = HeaderMap::new();
        upstream.append(
            HeaderName::from_static("set-cookie"),
            HeaderValue::from_static("a=1; Path=/"),
        );
        upstream.append(
            HeaderName::from_static("set-cookie"),
            HeaderValue::from_static("b=2; Path=/"),
        );
        let mut out = HeaderMap::new();
        copy_response_headers(&mut out, &upstream);
        assert_eq!(out.get_all("set-cookie").iter().count(), 2);
    }

    #[test]
    fn nominated_hop_by_hop_response_headers_are_dropped() {
        let mut upstream = HeaderMap::new();
        upstream.insert(CONNECTION, HeaderValue::from_static("x-secret-hop"));
        upstream.append(
            HeaderName::from_static("x-secret-hop"),
            HeaderValue::from_static("drop"),
        );
        upstream.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let mut out = HeaderMap::new();
        copy_response_headers(&mut out, &upstream);
        assert!(out.get("x-secret-hop").is_none());
        assert!(out.get("connection").is_none());
        assert_eq!(out.get(CONTENT_TYPE).unwrap(), "application/json");
    }

    #[test]
    fn jsonrpc_method_check_allows_standard_methods() {
        use crate::policy::Policy;
        use std::sync::Arc;

        let policy = Arc::new(
            Policy::parse(
                "schema_version = 1\nallow_classical_fallback = false\nrequire_ml_dsa = true\nreplay_window_secs = 300\n",
            )
            .unwrap(),
        );
        // Build a minimal ProxyState-like by testing check_jsonrpc_method directly.
        // We test it via the Policy method rather than the full state.
        assert!(policy.is_method_allowed("tools/list"));
        assert!(policy.is_method_allowed("tools/call"));
        assert!(policy.is_method_allowed("initialize"));
        assert!(!policy.is_method_allowed("admin/reset"));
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
