use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Response, StatusCode};
use http_body::Body as HttpBody;
use tokio::sync::{mpsc, OwnedSemaphorePermit};
use tokio_stream::wrappers::ReceiverStream;

use crate::audit::AuditLog;
use crate::policy::Policy;

use crate::proxy::framing::copy_response_headers;
use crate::proxy::state::{Metrics, StreamAbort, STREAM_ABORT_REASONS};

use super::*;

/// Record a stream abort. The stream is already terminated by the caller, so
/// a failed audit write cannot let more bytes through; it is reported on
/// stderr and in metrics. The fsyncing write runs under `spawn_blocking`.
pub(in crate::proxy) async fn audit_stream_abort(
    audit: &Arc<AuditLog>,
    metrics: &Metrics,
    reason: StreamAbort,
    detail: &str,
) {
    metrics.inc_stream_abort(reason);
    let event_detail = format!("reason={} {detail}", STREAM_ABORT_REASONS[reason as usize]);
    let audit = Arc::clone(audit);
    let result = tokio::task::spawn_blocking(move || audit.record("stream_aborted", &event_detail))
        .await
        .unwrap_or(Err(crate::audit::AuditError::Poisoned));
    if let Err(error) = result {
        eprintln!("q-sentinel: audit write failed: {error}");
        metrics.inc_audit_failure();
    }
}
#[allow(clippy::too_many_arguments)]
pub(in crate::proxy) fn streaming_response(
    audit: Arc<AuditLog>,
    metrics: Arc<Metrics>,
    policy: &Policy,
    status: StatusCode,
    headers: HeaderMap,
    upstream_body: hyper::body::Incoming,
    conn: PooledConn,
    permit: OwnedSemaphorePermit,
) -> Response<Body> {
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(STREAM_CHANNEL_CAPACITY);
    let limit = policy.max_stream_bytes();
    let chunk_timeout = Duration::from_secs(policy.stream_chunk_timeout_secs());
    let max_duration = Duration::from_secs(policy.max_stream_duration_secs());

    tokio::spawn(async move {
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
                )
                .await;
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
                        )
                        .await;
                    } else {
                        audit_stream_abort(
                            &audit,
                            &metrics,
                            StreamAbort::ChunkTimeout,
                            &format!("timeout_secs={}", chunk_timeout.as_secs()),
                        )
                        .await;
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
                    )
                    .await;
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
                        )
                        .await;
                        break;
                    }
                    match tokio::time::timeout(chunk_timeout, tx.send(Ok(data.clone()))).await {
                        Err(_) => {
                            audit_stream_abort(
                                &audit,
                                &metrics,
                                StreamAbort::ClientSendTimeout,
                                &format!("timeout_secs={}", chunk_timeout.as_secs()),
                            )
                            .await;
                            break;
                        }
                        Ok(Err(_)) => {
                            audit_stream_abort(
                                &audit,
                                &metrics,
                                StreamAbort::ClientCancelled,
                                "downstream_closed",
                            )
                            .await;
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
pub(in crate::proxy) async fn collect_capped(
    max_body_bytes: usize,
    stream_chunk_timeout_secs: u64,
    mut body: hyper::body::Incoming,
) -> Result<Bytes, ForwardFailure> {
    let limit = max_body_bytes;
    let frame_timeout = Duration::from_secs(stream_chunk_timeout_secs);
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
