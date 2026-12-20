use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::header::CONTENT_LENGTH;
use axum::http::{Method, Request, Response, StatusCode};
use serde_json::json;

use crate::policy::{find_policy_override, MAX_HEADER_BYTES};

use super::enforce::{authorize_jsonrpc, is_json_content_type, verify_envelope, JsonRpcDenial};
use super::framing::{header_block_bytes, validate_request_framing};
use super::state::{Outcome, ProxyState};
use super::upstream::{
    build_upstream_request, collect_capped, streaming_response, upstream_connection, ForwardFailure,
};

use super::*;

pub(super) async fn proxy_handler(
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
        Err(error) if is_length_limit(&error) => {
            return block(
                &state,
                StatusCode::PAYLOAD_TOO_LARGE,
                Outcome::BodyTooLarge,
                "request_body_rejected",
                &format!("reason=stream_limit limit={body_limit}"),
            )
            .await
        }
        // Anything else is a body that ended early or broke mid-read (for
        // example fewer bytes than Content-Length). It is still rejected, but
        // as bad framing rather than as an oversized body.
        Err(_) => {
            return block(
                &state,
                StatusCode::BAD_REQUEST,
                Outcome::BadFraming,
                "request_framing_rejected",
                "reason=incomplete_body",
            )
            .await
        }
    };

    let mut signer = None;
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
        match verified {
            Ok(fingerprint) => signer = Some(fingerprint),
            Err(failure) => {
                let (event, detail) = failure.audit_fields();
                failure.record(&state.metrics);
                return block(&state, failure.status(), failure.outcome(), event, &detail).await;
            }
        }
    }

    // The upstream must decode these bytes the way the authorization parse
    // did, so exactly one Content-Type, one media type and one charset are
    // accepted. Every Content-Type value is forwarded, so a second one would
    // reach the upstream unchecked.
    let mut content_types = parts
        .headers
        .get_all(axum::http::header::CONTENT_TYPE)
        .iter();
    let content_type_ok = match (content_types.next(), content_types.next()) {
        (Some(value), None) => value.to_str().is_ok_and(is_json_content_type),
        _ => false,
    };
    if !content_type_ok {
        return block(
            &state,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Outcome::JsonRpcMethodDenied,
            "content_type_rejected",
            "expected=application/json",
        )
        .await;
    }

    if let Err(denial) = authorize_jsonrpc(&state.policy, signer.as_deref(), &body) {
        let (outcome, event, detail) = match denial {
            JsonRpcDenial::Malformed(detail) | JsonRpcDenial::Method(detail) => (
                Outcome::JsonRpcMethodDenied,
                "jsonrpc_method_denied",
                detail,
            ),
            JsonRpcDenial::Tool(detail) => {
                (Outcome::JsonRpcToolDenied, "jsonrpc_tool_denied", detail)
            }
        };
        return block(&state, StatusCode::FORBIDDEN, outcome, event, &detail).await;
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
    // Same cap the audit log applies, so client and log see the same text.
    let detail = crate::audit::cap_detail(detail);
    let detail = detail.as_ref();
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

/// True when a body read failed because it exceeded the byte limit.
fn is_length_limit(error: &axum::Error) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(current) = source {
        if current.is::<http_body_util::LengthLimitError>() {
            return true;
        }
        source = current.source();
    }
    false
}
