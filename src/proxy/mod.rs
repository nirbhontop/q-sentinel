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
mod state;
mod upstream;

pub use state::ProxyConfig;
pub use upstream::{build_client_config, Upstream, REQUIRED_PQC_GROUP};

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, State};
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{Method, Request, Response, StatusCode};
use axum::routing::get;
use axum::Router;
use serde_json::json;
use thiserror::Error;

use crate::crypto::ReplayGuard;
use crate::policy::{find_policy_override, MAX_HEADER_BYTES};

use enforce::{check_jsonrpc_method, verify_envelope};
use framing::{header_block_bytes, validate_request_framing};
use state::{Metrics, Outcome, ProxyState};
use upstream::{
    build_upstream_request, collect_capped, streaming_response, upstream_connection,
    ForwardFailure, UpstreamPool,
};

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

    if let Some(denied) = check_jsonrpc_method(&state.policy, &body) {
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

async fn forward(
    state: &ProxyState,
    parts: &axum::http::request::Parts,
    body: Bytes,
) -> Result<Response<Body>, ForwardFailure> {
    let (mut conn, reused) =
        upstream_connection(&state.upstream, &state.tls, &state.pool, &state.policy).await?;
    if reused {
        state.metrics.inc_reused();
    }

    let request = build_upstream_request(&state.upstream, &state.upstream.authority, parts, &body)?;
    let (response, conn) = match conn.sender.send_request(request).await {
        Ok(response) => (response, conn),
        Err(error) => {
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

    if framing::is_streaming_response(&upstream_headers) {
        let permit = match Arc::clone(&state.streams).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => return Err(ForwardFailure::StreamCapacity),
        };
        return Ok(streaming_response(
            Arc::clone(&state.audit),
            Arc::clone(&state.metrics),
            &state.policy,
            status,
            upstream_headers,
            upstream_body,
            conn,
            permit,
        ));
    }

    let collected = collect_capped(
        state.policy.max_body_bytes(),
        state.policy.stream_chunk_timeout_secs(),
        upstream_body,
    )
    .await?;
    state.pool.release(conn);

    let mut outbound = Response::builder().status(status);
    if let Some(out_headers) = outbound.headers_mut() {
        framing::copy_response_headers(out_headers, &upstream_headers);
    }
    outbound
        .body(Body::from(collected))
        .map_err(|_| ForwardFailure::Transport("response_build_failed".to_string()))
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
                "schema_version = 1\nallow_classical_fallback = false\nrequire_ml_dsa = true\nreplay_window_secs = 300\n",
            )
            .unwrap(),
        );
        assert!(policy.is_method_allowed("tools/list"));
        assert!(policy.is_method_allowed("tools/call"));
        assert!(policy.is_method_allowed("initialize"));
        assert!(!policy.is_method_allowed("admin/reset"));
    }
}
