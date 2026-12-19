use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::StatusCode;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;

use super::helpers::*;

#[tokio::test]
async fn test_valid_pqc_and_ml_dsa_passes() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    let headers = sign_headers(&keypair, BODY);
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::OK, "unexpected response: {response}");
    assert!(response.contains("\"ok\":true"));

    let received = upstream.received();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0], BODY);

    let report = verify_chain(&proxy.audit_path).unwrap();
    assert_eq!(report.entries, 0);

    let (status, health) = get_health(proxy.addr).await;
    assert_eq!(status, StatusCode::OK);
    assert!(health.contains("require_ml_dsa"));
    assert!(health.contains("pool_key"));
    assert!(health.contains("policy_sha3"));
}

#[tokio::test]
async fn test_pool_reuses_verified_connections() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    for _ in 0..3 {
        let headers = sign_headers(&keypair, BODY);
        let (status, response) = post(proxy.addr, &headers, BODY).await;
        assert_eq!(status, StatusCode::OK, "response: {response}");
    }
    assert_eq!(upstream.received().len(), 3);

    let metrics = get_metrics(proxy.addr).await;
    assert_eq!(
        metric(&metrics, "qsentinel_requests_total{outcome=\"ok\"}"),
        3
    );
    assert!(
        metric(&metrics, "qsentinel_upstream_pool_reused_total") >= 2,
        "expected pooled reuse for sequential requests:\n{metrics}"
    );
    verify_chain(&proxy.audit_path).unwrap();
}

#[tokio::test]
async fn test_pool_evicts_connection_after_idle_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy_with(dir.path(), &upstream, &[], "idle_timeout_secs = 1\n");

    let headers = sign_headers(&keypair, BODY);
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::OK, "response: {response}");

    tokio::time::sleep(Duration::from_millis(1_300)).await;

    let headers = sign_headers(&keypair, BODY);
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::OK, "response: {response}");

    let metrics = get_metrics(proxy.addr).await;
    assert_eq!(
        metric(&metrics, "qsentinel_upstream_pool_reused_total"),
        0,
        "stale connection was reused:\n{metrics}"
    );
    assert_eq!(upstream.received().len(), 2);
}

#[tokio::test]
async fn test_ambiguous_send_is_not_retried() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream_mode(dir.path(), true, Mode::CloseOnSecond).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    let headers = sign_headers(&keypair, BODY);
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::OK, "warmup response: {response}");

    // The pooled socket can accept a request and then die before the response.
    // The request body reached the mock (so it may have executed); the proxy
    // must return a controlled 502 and must NOT re-send it on a fresh socket.
    let headers = sign_headers(&keypair, BODY);
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "response: {response}");
    assert!(
        response.contains("send_ambiguous"),
        "ambiguity was mislabeled: {response}"
    );

    assert_eq!(
        upstream.received().len(),
        2,
        "the ambiguous request was retried and executed twice"
    );
    wait_until_audited(&proxy.audit_path, 1).await;
    assert_eq!(audit_events(&proxy.audit_path), vec!["upstream_error"]);
    assert!(
        audit_text(&proxy.audit_path).contains("send_ambiguous"),
        "audit detail missing ambiguity: {}",
        audit_text(&proxy.audit_path)
    );

    let metrics = get_metrics(proxy.addr).await;
    assert_eq!(
        metric(&metrics, "qsentinel_requests_total{outcome=\"ok\"}"),
        1
    );
    assert_eq!(
        metric(
            &metrics,
            "qsentinel_requests_total{outcome=\"upstream_error\"}"
        ),
        1
    );
    verify_chain(&proxy.audit_path).unwrap();
}

#[tokio::test]
async fn test_streaming_sse_relay_preserves_chunks_and_type() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream_mode(
        dir.path(),
        true,
        Mode::Sse {
            chunks: 2,
            gap_ms: 700,
        },
    )
    .await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    let headers = sign_headers(&keypair, BODY);
    let request = request_builder(proxy.addr, "/mcp", None, "application/json", &headers)
        .body(Full::new(Bytes::copy_from_slice(BODY)))
        .unwrap();

    let started = Instant::now();
    let response = client().request(request).await.expect("proxy request");
    assert_eq!(response.status(), StatusCode::OK);
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(
        content_type.starts_with("text/event-stream"),
        "content type was rewritten: {content_type}"
    );

    let mut body = response.into_body();
    let mut first_frame_at = None;
    let mut collected = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.expect("stream frame");
        if let Some(data) = frame.data_ref() {
            if first_frame_at.is_none() {
                first_frame_at = Some(started.elapsed());
            }
            collected.extend_from_slice(data);
        }
    }
    let elapsed = started.elapsed();

    let first_frame_at = first_frame_at.expect("no streamed frames reached the client");
    assert!(
        first_frame_at < Duration::from_millis(400),
        "first SSE frame was buffered for {first_frame_at:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(600),
        "stream ended before the second frame was produced: {elapsed:?}"
    );
    let text = String::from_utf8_lossy(&collected);
    assert!(
        text.contains("data: {\"n\":0}"),
        "first chunk missing: {text}"
    );
    assert!(
        text.contains("data: {\"n\":1}"),
        "second chunk missing: {text}"
    );
    assert_eq!(upstream.received().len(), 1);
    verify_chain(&proxy.audit_path).unwrap();
}

#[tokio::test]
async fn test_stream_byte_cap_truncates_and_audits() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream_mode(dir.path(), true, Mode::Flood { chunk_size: 64 }).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy_with(dir.path(), &upstream, &[], "max_stream_bytes = 1024\n");

    let headers = sign_headers(&keypair, BODY);
    let request = request_builder(proxy.addr, "/mcp", None, "application/json", &headers)
        .body(Full::new(Bytes::copy_from_slice(BODY)))
        .unwrap();
    let response = client().request(request).await.expect("proxy request");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert!(!body.is_empty(), "no bytes reached the client");
    assert!(
        body.len() <= 1024,
        "stream cap exceeded: {} bytes relayed",
        body.len()
    );

    wait_until_audited(&proxy.audit_path, 1).await;
    assert_eq!(audit_events(&proxy.audit_path), vec!["stream_aborted"]);
    assert!(
        audit_text(&proxy.audit_path).contains("reason=byte_cap"),
        "audit detail missing cap reason: {}",
        audit_text(&proxy.audit_path)
    );
    let metrics = get_metrics(proxy.addr).await;
    assert_eq!(
        metric(
            &metrics,
            "qsentinel_stream_aborted_total{reason=\"byte_cap\"}"
        ),
        1
    );
    verify_chain(&proxy.audit_path).unwrap();
}

#[tokio::test]
async fn test_stream_idle_timeout_aborts_and_audits() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream_mode(dir.path(), true, Mode::Stall).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy_with(
        dir.path(),
        &upstream,
        &[],
        "stream_chunk_timeout_secs = 1\n",
    );

    let headers = sign_headers(&keypair, BODY);
    let request = request_builder(proxy.addr, "/mcp", None, "application/json", &headers)
        .body(Full::new(Bytes::copy_from_slice(BODY)))
        .unwrap();
    let started = Instant::now();
    let response = client().request(request).await.expect("proxy request");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let elapsed = started.elapsed();

    assert_eq!(&body[..], b"data: first\n\n");
    assert!(
        elapsed >= Duration::from_millis(700),
        "idle timeout fired early: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "idle timeout did not abort the stream: {elapsed:?}"
    );

    wait_until_audited(&proxy.audit_path, 1).await;
    assert_eq!(audit_events(&proxy.audit_path), vec!["stream_aborted"]);
    assert!(
        audit_text(&proxy.audit_path).contains("reason=chunk_timeout"),
        "audit detail missing timeout reason: {}",
        audit_text(&proxy.audit_path)
    );
    verify_chain(&proxy.audit_path).unwrap();
}

#[tokio::test]
async fn test_stream_lifetime_cap_aborts_and_audits() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream_mode(dir.path(), true, Mode::Stall).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy_with(
        dir.path(),
        &upstream,
        &[],
        "max_stream_duration_secs = 1\nstream_chunk_timeout_secs = 5\n",
    );

    let headers = sign_headers(&keypair, BODY);
    let request = request_builder(proxy.addr, "/mcp", None, "application/json", &headers)
        .body(Full::new(Bytes::copy_from_slice(BODY)))
        .unwrap();
    let started = Instant::now();
    let response = client().request(request).await.expect("proxy request");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let elapsed = started.elapsed();

    assert_eq!(&body[..], b"data: first\n\n");
    assert!(
        elapsed >= Duration::from_millis(700) && elapsed < Duration::from_secs(5),
        "lifetime cap did not fire in the expected window: {elapsed:?}"
    );
    wait_for_audit_detail(&proxy.audit_path, "reason=duration_cap").await;
    let metrics = get_metrics(proxy.addr).await;
    assert_eq!(
        metric(
            &metrics,
            "qsentinel_stream_aborted_total{reason=\"duration_cap\"}"
        ),
        1
    );
}

#[tokio::test]
async fn test_global_stream_limit_rejects_excess_stream() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream_mode(dir.path(), true, Mode::Stall).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy_with(
        dir.path(),
        &upstream,
        &[],
        "max_concurrent_streams = 1\nmax_stream_duration_secs = 10\n",
    );

    let headers = sign_headers(&keypair, BODY);
    let request = request_builder(proxy.addr, "/mcp", None, "application/json", &headers)
        .body(Full::new(Bytes::copy_from_slice(BODY)))
        .unwrap();
    let response = client()
        .request(request)
        .await
        .expect("first stream request");
    assert_eq!(response.status(), StatusCode::OK);
    let mut first_body = response.into_body();
    // Read one frame so the relay task is definitely running and holding the
    // stream permit.
    let first_frame = first_body.frame().await.unwrap().unwrap();
    assert!(first_frame.data_ref().is_some());

    let headers = sign_headers(&keypair, BODY);
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "second stream was admitted: {response}"
    );
    assert!(response.contains("stream_capacity_exceeded"));

    let metrics = get_metrics(proxy.addr).await;
    assert_eq!(
        metric(
            &metrics,
            "qsentinel_requests_total{outcome=\"stream_capacity\"}"
        ),
        1
    );
    assert_eq!(metric(&metrics, "qsentinel_active_streams"), 1);
    drop(first_body);
}

#[tokio::test]
async fn test_client_cancellation_is_audited() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream_mode(dir.path(), true, Mode::Flood { chunk_size: 256 }).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    let headers = sign_headers(&keypair, BODY);
    let request = request_builder(proxy.addr, "/mcp", None, "application/json", &headers)
        .body(Full::new(Bytes::copy_from_slice(BODY)))
        .unwrap();
    let response = client().request(request).await.expect("proxy request");
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body();
    let first_frame = body.frame().await.unwrap().unwrap();
    assert!(first_frame.data_ref().is_some());
    // Drop the client side of the stream. The relay must stop reading upstream
    // and audit the cancellation instead of spinning against a closed channel.
    drop(body);
    drop(first_frame);

    wait_for_audit_detail(&proxy.audit_path, "reason=client_cancelled").await;
    let metrics = get_metrics(proxy.addr).await;
    assert_eq!(
        metric(
            &metrics,
            "qsentinel_stream_aborted_total{reason=\"client_cancelled\"}"
        ),
        1
    );
}

#[tokio::test]
async fn test_duplicate_set_cookie_headers_are_preserved() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream_mode(dir.path(), true, Mode::SetCookies).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    let headers = sign_headers(&keypair, BODY);
    let request = request_builder(proxy.addr, "/mcp", None, "application/json", &headers)
        .body(Full::new(Bytes::copy_from_slice(BODY)))
        .unwrap();
    let response = client().request(request).await.expect("proxy request");
    assert_eq!(response.status(), StatusCode::OK);
    let cookies: Vec<String> = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|value| value.to_str().unwrap().to_string())
        .collect();
    assert_eq!(cookies.len(), 2, "Set-Cookie headers were collapsed");
    assert!(cookies.iter().any(|value| value.starts_with("first=1")));
    assert!(cookies.iter().any(|value| value.starts_with("second=2")));
}

#[tokio::test]
async fn test_measures_proxy_overhead() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy_with(dir.path(), &upstream, &[], "idle_timeout_secs = 1\n");

    // First request pays process warm-up plus the full TLS 1.3 +
    // X25519MLKEM768 handshake.
    let headers = sign_headers(&keypair, BODY);
    let started = Instant::now();
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    let first_micros = started.elapsed().as_micros() as u64;
    assert_eq!(status, StatusCode::OK, "response: {response}");

    // Warm the client connection and the proxy process.
    for _ in 0..5 {
        let headers = sign_headers(&keypair, BODY);
        let (status, _) = post(proxy.addr, &headers, BODY).await;
        assert_eq!(status, StatusCode::OK);
    }

    let samples = 100usize;
    let mut micros = Vec::with_capacity(samples);
    for _ in 0..samples {
        let headers = sign_headers(&keypair, BODY);
        let started = Instant::now();
        let (status, _) = post(proxy.addr, &headers, BODY).await;
        micros.push(started.elapsed().as_micros() as u64);
        assert_eq!(status, StatusCode::OK);
    }

    // Let the pooled connection expire, then pay a fresh handshake on a warm
    // process: this isolates handshake cost from process start-up cost.
    tokio::time::sleep(Duration::from_millis(1_300)).await;
    let headers = sign_headers(&keypair, BODY);
    let started = Instant::now();
    let (status, _) = post(proxy.addr, &headers, BODY).await;
    let reconnect_micros = started.elapsed().as_micros() as u64;
    assert_eq!(status, StatusCode::OK);

    micros.sort_unstable();
    let median = micros[samples / 2];
    let p95 = micros[(samples * 95 / 100).min(samples - 1)];
    let max = *micros.last().unwrap();
    println!(
        "proxy round trip (signed request): first(cold process+PQC TLS)={first_micros} us; fresh TLS on warm process={reconnect_micros} us; pooled median={median} us p95={p95} us max={max} us over {samples} requests"
    );
    assert!(
        median < 500_000,
        "median latency unexpectedly high: {median} us"
    );
}

#[tokio::test]
async fn test_metrics_endpoint_counts_outcomes() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    let headers = sign_headers(&keypair, BODY);
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::OK, "response: {response}");
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "response: {response}");

    let metrics = get_metrics(proxy.addr).await;
    assert_eq!(
        metric(&metrics, "qsentinel_requests_total{outcome=\"ok\"}"),
        1
    );
    assert_eq!(
        metric(&metrics, "qsentinel_requests_total{outcome=\"replay\"}"),
        1
    );
    assert_eq!(
        metric(
            &metrics,
            "qsentinel_requests_total{outcome=\"sig_failure\"}"
        ),
        0
    );
    assert_eq!(metric(&metrics, "qsentinel_replay_blocks_total"), 1);
    assert_eq!(
        metric(
            &metrics,
            "qsentinel_sig_failures_total{reason=\"invalid_signature\"}"
        ),
        0
    );
    assert_eq!(metric(&metrics, "qsentinel_upstream_pool_reused_total"), 0);
    assert!(metrics.contains("# TYPE qsentinel_requests_total counter"));
    assert!(metrics.contains("qsentinel_active_streams 0"));
    assert!(metrics.contains("qsentinel_audit_failures_total 0"));
}

// â€" chunked client needed for oversized body test â€"

#[tokio::test]
async fn test_chunked_oversized_body_rejected_413() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy_with(dir.path(), &upstream, &[], "max_body_bytes = 1024\n");

    let headers = sign_headers(&keypair, BODY);
    let mut builder = request_builder(proxy.addr, "/mcp", None, "application/json", &headers);
    for (name, value) in &headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    // Four 512-byte chunks with no Content-Length: hyper emits chunked
    // transfer encoding, so only the streamed-frame cap can reject it.
    let chunks = vec![Bytes::from(vec![b'a'; 512]); 4];
    let request = builder.body(chunked_body(chunks)).unwrap();

    let chunked_client: Client<_, TestBody> =
        Client::builder(TokioExecutor::new()).build_http::<TestBody>();
    let response = chunked_client
        .request(request)
        .await
        .expect("chunked request");
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert!(
        String::from_utf8_lossy(&body).contains("stream_limit"),
        "streamed cap did not fire: {}",
        String::from_utf8_lossy(&body)
    );

    assert!(upstream.received().is_empty());
    wait_until_audited(&proxy.audit_path, 1).await;
    assert_eq!(
        audit_events(&proxy.audit_path),
        vec!["request_body_rejected"]
    );
    assert!(
        audit_text(&proxy.audit_path).contains("reason=stream_limit"),
        "audit detail missing stream limit: {}",
        audit_text(&proxy.audit_path)
    );
    verify_chain(&proxy.audit_path).unwrap();
}

/// F8 — `max_concurrent_requests = 1` returns 429 for a second in-flight
/// request rather than processing it. `SlowJson` delays the upstream response
/// by 2 s, keeping the request-concurrency permit held the whole time.
#[tokio::test]
async fn test_concurrency_limit_returns_429() {
    use bytes::Bytes;
    use http_body_util::Full;

    let dir = tempfile::tempdir().unwrap();
    // SlowJson delays the whole upstream response so the permit is held 2 s.
    let upstream = start_upstream_mode(dir.path(), true, Mode::SlowJson { delay_ms: 2_000 }).await;
    let keypair = run_keygen(dir.path());
    // max_concurrent_streams set high so it does not interfere.
    let proxy = start_proxy_with(
        dir.path(),
        &upstream,
        &[],
        "max_concurrent_requests = 1\nmax_concurrent_streams = 1\n",
    );

    // First request: upstream takes 2 s to reply — holds the request permit.
    let headers = sign_headers(&keypair, BODY);
    let first_request = request_builder(proxy.addr, "/mcp", None, "application/json", &headers)
        .body(Full::new(Bytes::copy_from_slice(BODY)))
        .unwrap();
    let first_future = tokio::spawn(async move { client().request(first_request).await });

    // Give the first request time to reach the upstream (but not get a reply).
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    // Second request: should be rejected immediately with 429.
    let headers = sign_headers(&keypair, BODY);
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "second request should be rate-limited: {response}"
    );
    assert!(
        response.contains("concurrency_limit"),
        "unexpected response: {response}"
    );

    let metrics = get_metrics(proxy.addr).await;
    assert_eq!(
        metric(
            &metrics,
            "qsentinel_requests_total{outcome=\"concurrency_limit\"}"
        ),
        1
    );

    first_future.abort();
}

/// Slow client. The upstream floods; the client takes the response headers
/// and then never reads the body. Once socket buffers fill, the relay's send
/// to the client blocks past `stream_chunk_timeout_secs`, and the stream is
/// cut with `reason=client_send_timeout`. The byte, duration and idle limits
/// are set high, so they cannot be what fires.
#[tokio::test]
async fn test_slow_client_send_timeout_aborts_and_audits() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream_mode(
        dir.path(),
        true,
        Mode::Flood {
            chunk_size: 64 * 1024,
        },
    )
    .await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy_with(
        dir.path(),
        &upstream,
        &[],
        "max_stream_bytes = 1073741824\nstream_chunk_timeout_secs = 1\nmax_stream_duration_secs = 120\n",
    );

    let headers = sign_headers(&keypair, BODY);
    let request = request_builder(proxy.addr, "/mcp", None, "application/json", &headers)
        .body(Full::new(Bytes::copy_from_slice(BODY)))
        .unwrap();
    let response = client().request(request).await.expect("proxy request");
    assert_eq!(response.status(), StatusCode::OK);
    // Hold the body without reading it.
    let _unread = response;

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !audit_text(&proxy.audit_path).contains("reason=client_send_timeout") {
        assert!(
            std::time::Instant::now() < deadline,
            "no client_send_timeout abort; audit: {}",
            audit_text(&proxy.audit_path)
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(audit_events(&proxy.audit_path), vec!["stream_aborted"]);
    let metrics = get_metrics(proxy.addr).await;
    assert_eq!(
        metric(
            &metrics,
            "qsentinel_stream_aborted_total{reason=\"client_send_timeout\"}"
        ),
        1
    );
    verify_chain(&proxy.audit_path).unwrap();
}

/// A non-loopback address of this host, found without sending a packet
/// (connecting a UDP socket only selects a route).
fn local_non_loopback_ip() -> Option<std::net::IpAddr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

/// `/healthz` and `/metrics` answer 404 to a peer that is not loopback, and
/// 200 to loopback on the same listener. With
/// `allow_remote_health_metrics = true` the remote peer gets 200. On CI a
/// missing non-loopback address is a failure, not a skip.
#[tokio::test]
async fn test_health_and_metrics_hidden_from_non_loopback_peer() {
    let Some(ip) = local_non_loopback_ip() else {
        assert!(
            std::env::var_os("CI").is_none(),
            "no non-loopback address on CI"
        );
        eprintln!("SKIPPED: no non-loopback address on this host");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;

    for (allow, remote_status) in [(false, StatusCode::NOT_FOUND), (true, StatusCode::OK)] {
        let sub = dir.path().join(format!("allow-{allow}"));
        let extra = if allow {
            "allow_remote_health_metrics = true\n"
        } else {
            ""
        };
        let proxy = start_proxy_full(
            &sub,
            &upstream,
            &[],
            extra,
            &upstream.ca_pem,
            "0.0.0.0:0",
            &["--allow-remote-listen"],
        );
        let port = proxy.addr.port();
        let remote = std::net::SocketAddr::new(ip, port);
        let loopback = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        for path in ["/healthz", "/metrics"] {
            let (status, body) = get(remote, path).await;
            assert_eq!(
                status, remote_status,
                "{path} from {ip} (allow={allow}): {body}"
            );
            let (status, body) = get(loopback, path).await;
            assert_eq!(status, StatusCode::OK, "{path} from loopback: {body}");
        }
    }
    assert!(upstream.received().is_empty());
}
