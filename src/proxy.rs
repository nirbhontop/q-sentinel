//! Enforcing local proxy for MCP JSON-RPC traffic.
//!
//! Request path:
//!
//! 1. Any policy-override header is rejected immediately.
//! 2. If `require_ml_dsa` is set, the ML-DSA-65 envelope is verified against
//!    the exact request bytes, the timestamp is checked against the replay
//!    window, the key fingerprint is checked against the revocation list, and
//!    the nonce is checked for replay.
//! 3. A fresh TLS connection to the upstream is established. When
//!    `allow_classical_fallback` is false, the negotiated key-exchange group
//!    must be `X25519MLKEM768`; otherwise the connection is closed before a
//!    single HTTP byte is written.
//! 4. The request is forwarded, the response is bounded and relayed.
//!
//! Every rejection is written to the hash-chained audit log.

use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE, HOST};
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
use tokio_rustls::TlsConnector;

use crate::audit::AuditLog;
use crate::crypto::{self, ReplayError, ReplayGuard};
use crate::policy::{find_policy_override, is_override_header, Policy};

/// Largest request or response body the proxy will buffer.
pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Total time allowed for one upstream round trip.
pub const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);
/// The only accepted hybrid group when classical fallback is disabled.
pub const REQUIRED_PQC_GROUP: &str = "X25519MLKEM768";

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
    #[error("failed to bind listener: {0}")]
    Bind(#[from] std::io::Error),
    #[error("server error: {0}")]
    Serve(std::io::Error),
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

struct ProxyState {
    policy: Arc<Policy>,
    audit: Arc<AuditLog>,
    guard: ReplayGuard,
    tls: Arc<ClientConfig>,
    upstream: Upstream,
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
    let guard = ReplayGuard::new(config.policy.replay_window_secs(), 100_000);

    let state = Arc::new(ProxyState {
        policy: Arc::clone(&config.policy),
        audit: config.audit,
        guard,
        tls,
        upstream,
    });

    let app = Router::new()
        .route("/healthz", get(healthz))
        .fallback(proxy_handler)
        .with_state(Arc::clone(&state));

    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    let local = listener.local_addr()?;
    println!("q-sentinel listening on http://{local}");
    println!(
        "q-sentinel upstream={} policy_sha3={} require_ml_dsa={} allow_classical_fallback={}",
        state.upstream.display(),
        state.policy.sha3_hex(),
        state.policy.require_ml_dsa(),
        state.policy.allow_classical_fallback(),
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
        }),
    )
}

async fn proxy_handler(
    State(state): State<Arc<ProxyState>>,
    request: Request<Body>,
) -> Response<Body> {
    if request.method() != Method::POST {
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
            "policy_override_attempt",
            &format!("header={name}"),
        );
    }

    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, MAX_BODY_BYTES).await {
        Ok(body) => body,
        Err(_) => {
            return block(
                &state,
                StatusCode::PAYLOAD_TOO_LARGE,
                "request_body_rejected",
                "limit=2097152",
            )
        }
    };

    if state.policy.require_ml_dsa() {
        if let Err(failure) = verify_envelope(&state, &parts.headers, &body) {
            let (event, detail) = failure.audit_fields();
            let status = match failure {
                EnvelopeFailure::RevokedKey(_) => StatusCode::FORBIDDEN,
                _ => StatusCode::FORBIDDEN,
            };
            return block(&state, status, event, &detail);
        }
    }

    match tokio::time::timeout(UPSTREAM_TIMEOUT, forward(&state, &parts, body)).await {
        Ok(Ok(response)) => response,
        Ok(Err(ForwardFailure::Downgrade { negotiated })) => block(
            &state,
            StatusCode::BAD_GATEWAY,
            "tls_downgrade_blocked",
            &format!("negotiated={negotiated}"),
        ),
        Ok(Err(ForwardFailure::Transport(code))) => {
            block(&state, StatusCode::BAD_GATEWAY, "upstream_error", &code)
        }
        Err(_) => block(
            &state,
            StatusCode::BAD_GATEWAY,
            "upstream_error",
            "timeout=30s",
        ),
    }
}

enum EnvelopeFailure {
    MissingHeader(&'static str),
    MalformedHeader(&'static str),
    StaleTimestamp { skew_secs: u64 },
    RevokedKey(String),
    InvalidSignature,
    Replay,
    NonceCacheFull,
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
            Self::InvalidSignature => (
                "envelope_signature_invalid",
                "algorithm=ml-dsa-65".to_string(),
            ),
            Self::Replay => ("nonce_replay", "duplicate_nonce".to_string()),
            Self::NonceCacheFull => ("nonce_cache_exhausted", "refusing_new_nonce".to_string()),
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

    if !state
        .guard
        .timestamp_is_fresh(timestamp, crypto::unix_now())
    {
        let skew_secs = crypto::unix_now().abs_diff(timestamp);
        return Err(EnvelopeFailure::StaleTimestamp { skew_secs });
    }

    let public_key = hex::decode(public_key_hex)
        .map_err(|_| EnvelopeFailure::MalformedHeader(crypto::PUBKEY_HEADER))?;
    let signature = hex::decode(signature_hex)
        .map_err(|_| EnvelopeFailure::MalformedHeader(crypto::SIG_HEADER))?;

    let fingerprint = crypto::fingerprint(&public_key);
    if state.policy.is_revoked(&fingerprint) {
        return Err(EnvelopeFailure::RevokedKey(fingerprint));
    }

    crypto::verify_signature(&public_key, timestamp, &nonce_canonical, body, &signature)
        .map_err(|_| EnvelopeFailure::InvalidSignature)?;

    state
        .guard
        .record_nonce(nonce, crypto::unix_now())
        .map_err(|error| match error {
            ReplayError::DuplicateNonce => EnvelopeFailure::Replay,
            ReplayError::CacheExhausted | ReplayError::Poisoned => EnvelopeFailure::NonceCacheFull,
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

async fn forward(
    state: &ProxyState,
    parts: &axum::http::request::Parts,
    body: axum::body::Bytes,
) -> Result<Response<Body>, ForwardFailure> {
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

    if !state.policy.allow_classical_fallback() && negotiated != REQUIRED_PQC_GROUP {
        // Drop the socket without writing a single HTTP byte. The JSON-RPC
        // payload is never transmitted to a non-hybrid endpoint.
        return Err(ForwardFailure::Downgrade { negotiated });
    }

    let io = TokioIo::new(tls);
    let (mut sender, connection) = http1::handshake(io).await.map_err(|error| {
        eprintln!("q-sentinel: upstream HTTP handshake failed: {error}");
        ForwardFailure::Transport("http_handshake_failed".to_string())
    })?;
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });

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

    let request = builder
        .body(Full::new(body))
        .map_err(|_| ForwardFailure::Transport("request_build_failed".to_string()))?;

    let response = sender.send_request(request).await.map_err(|error| {
        eprintln!("q-sentinel: upstream request failed: {error}");
        ForwardFailure::Transport("upstream_request_failed".to_string())
    })?;
    connection_task.abort();

    let status = response.status();
    let upstream_headers = response.headers().clone();
    let upstream_body = response.into_body();
    if HttpBody::size_hint(&upstream_body)
        .upper()
        .is_some_and(|upper| upper > MAX_BODY_BYTES as u64)
    {
        return Err(ForwardFailure::Transport("response_too_large".to_string()));
    }
    let collected = upstream_body
        .collect()
        .await
        .map_err(|_| ForwardFailure::Transport("response_read_failed".to_string()))?
        .to_bytes();
    if collected.len() > MAX_BODY_BYTES {
        return Err(ForwardFailure::Transport("response_too_large".to_string()));
    }

    let mut outbound = Response::builder().status(status);
    if let Some(out_headers) = outbound.headers_mut() {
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
    let response = outbound
        .body(Body::from(collected))
        .map_err(|_| ForwardFailure::Transport("response_build_failed".to_string()))?;
    Ok(response)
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

fn block(state: &ProxyState, status: StatusCode, event: &str, detail: &str) -> Response<Body> {
    if let Err(error) = state.audit.record(event, detail) {
        eprintln!("q-sentinel: audit write failed: {error}");
    }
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
}
