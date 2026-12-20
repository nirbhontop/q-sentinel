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
//!    re-checked before reuse. A failed send is never retried.
//! 5. The request is forwarded. Streaming responses are relayed chunk by chunk
//!    under a byte ceiling, an idle timeout, a lifetime ceiling, and a global
//!    concurrency limit.
//!
//! Every rejection is written to the hash-chained audit log.

mod enforce;
mod framing;
mod handler;
mod state;
mod upstream;

pub use state::ProxyConfig;
pub use upstream::{build_client_config, Upstream, REQUIRED_PQC_GROUP};

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{Response, StatusCode};
use axum::routing::get;
use axum::Router;
use serde_json::json;
use thiserror::Error;

use crate::crypto::ReplayGuard;

use handler::proxy_handler;
use state::{Metrics, ProxyState};
use upstream::UpstreamPool;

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

/// Refuse a non-loopback listener unless the operator opted in.
pub fn validate_listen(listen: SocketAddr, allow_remote: bool) -> Result<(), ProxyError> {
    if listen.ip().is_loopback() || allow_remote {
        Ok(())
    } else {
        Err(ProxyError::RemoteListenRefused(listen))
    }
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
        requests: Arc::new(tokio::sync::Semaphore::new(
            config.policy.max_concurrent_requests(),
        )),
        streams: Arc::new(tokio::sync::Semaphore::new(
            config.policy.max_concurrent_streams(),
        )),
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
    use crate::policy::find_policy_override;
    use axum::http::{HeaderMap, HeaderName, HeaderValue};

    #[test]
    fn policy_cannot_be_overridden_by_request_headers() {
        let headers = HeaderMap::new();
        assert!(find_policy_override(&headers).is_none());
        let mut headers = HeaderMap::new();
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
    fn jsonrpc_method_check_allows_standard_methods() {
        use crate::policy::Policy;
        use std::sync::Arc;

        let policy = Arc::new(
            Policy::parse(
                "schema_version = 1\ndeployment_mode = \"development\"\nallow_classical_fallback = false\nrequire_ml_dsa = true\nreplay_window_secs = 300\n",
            )
            .unwrap(),
        );
        assert!(policy.is_method_allowed("tools/list"));
        assert!(policy.is_method_allowed("tools/call"));
        assert!(policy.is_method_allowed("initialize"));
        assert!(!policy.is_method_allowed("admin/reset"));
    }
}
