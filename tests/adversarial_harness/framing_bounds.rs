use std::process::Stdio;
use std::time::{Duration, Instant};

use hyper::StatusCode;

use super::helpers::*;

#[tokio::test]
async fn test_ambiguous_framing_never_reaches_upstream() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    // hyper owns HTTP/1.1 framing: when both CL and TE are present it selects
    // one framing and normalizes the header map before the handler runs. The
    // proxy never forwards framing headers at all and always re-frames the
    // exact buffered bytes for the upstream request, so a client-side framing
    // discrepancy cannot desynchronize the upstream connection. This request
    // is additionally unsigned, so it is rejected before forwarding.
    let smuggled = "POST /mcp HTTP/1.1\r\nhost: proxy\r\ncontent-length: 4\r\n\
         transfer-encoding: chunked\r\ncontent-type: application/json\r\n\
         connection: close\r\n\r\n0\r\n\r\n";
    let response = raw_request(proxy.addr, smuggled).await;
    assert!(
        response.starts_with("HTTP/1.1 400") || response.starts_with("HTTP/1.1 403"),
        "ambiguous framing was not rejected: {response}"
    );

    // Duplicate, conflicting Content-Length is rejected by the parser.
    let duplicate = format!(
        "POST /mcp HTTP/1.1\r\nhost: proxy\r\ncontent-length: 4\r\n\
         content-length: 5\r\ncontent-type: application/json\r\n\
         connection: close\r\n\r\n{}",
        String::from_utf8_lossy(BODY)
    );
    let response = raw_request(proxy.addr, &duplicate).await;
    assert!(
        response.starts_with("HTTP/1.1 400"),
        "duplicate CL was not rejected: {response}"
    );

    assert!(
        upstream.received().is_empty(),
        "an ambiguous request reached the upstream"
    );
}

#[tokio::test]
async fn test_oversized_header_block_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    let padding = "a".repeat(70_000);
    let request = format!(
        "POST /mcp HTTP/1.1\r\nhost: proxy\r\nx-pad: {padding}\r\n\
         content-length: 0\r\ncontent-type: application/json\r\n\
         connection: close\r\n\r\n"
    );
    let response = raw_request(proxy.addr, &request).await;
    assert!(
        response.starts_with("HTTP/1.1 431"),
        "oversized headers were not rejected: {}",
        &response[..response.len().min(200)]
    );
    assert!(upstream.received().is_empty());
}

#[tokio::test]
async fn test_rejects_oversized_request_before_reading() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy_with(dir.path(), &upstream, &[], "max_body_bytes = 64\n");

    assert!(
        BODY.len() > 64,
        "test payload must exceed the configured cap"
    );
    let headers = sign_headers(&keypair, BODY);
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "response: {response}"
    );
    assert!(response.contains("request_body_rejected"));
    assert!(
        response.contains("content_length"),
        "content-length precheck did not fire: {response}"
    );

    assert!(upstream.received().is_empty());
    wait_until_audited(&proxy.audit_path, 1).await;
    assert_eq!(
        audit_events(&proxy.audit_path),
        vec!["request_body_rejected"]
    );
    verify_chain(&proxy.audit_path).unwrap();
}

#[tokio::test]
async fn test_remote_listen_requires_explicit_flag() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let policy_path = dir.path().join("policy.toml");
    std::fs::write(&policy_path, policy_toml(&upstream.ca_pem, &[], "")).unwrap();

    let mut child = std::process::Command::new(BIN)
        .arg("proxy")
        .arg("--policy")
        .arg(&policy_path)
        .arg("--listen")
        .arg("0.0.0.0:0")
        .arg("--upstream")
        .arg(format!("https://127.0.0.1:{}", upstream.addr.port()))
        .arg("--audit-log")
        .arg(dir.path().join("audit.jsonl"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn q-sentinel proxy");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(!status.success(), "remote listen was accepted silently");
            let stderr = child
                .stderr
                .take()
                .map(std::io::read_to_string)
                .and_then(Result::ok)
                .unwrap_or_default();
            assert!(
                stderr.contains("non-loopback"),
                "unexpected refusal message: {stderr}"
            );
            break;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("proxy did not refuse a non-loopback listener");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

// A Connection value the proxy cannot read could hide a nominated hop-by-hop
// header. It is rejected with the exact framing reason and never forwarded.
#[tokio::test]
async fn test_unreadable_connection_header_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    let request = format!(
        "POST /mcp HTTP/1.1\r\nhost: proxy\r\ncontent-length: {}\r\n\
         content-type: application/json\r\nconnection: x-hop\u{ff}\r\n\
         connection: close\r\n\r\n{}",
        BODY.len(),
        String::from_utf8_lossy(BODY)
    );
    let response = raw_request(proxy.addr, &request).await;
    assert!(
        response.starts_with("HTTP/1.1 400"),
        "unreadable Connection header was not rejected: {response}"
    );
    wait_for_audit_detail(&proxy.audit_path, "reason=malformed_connection").await;
    assert!(upstream.received().is_empty());
}

// A body shorter than its Content-Length (client half-closes early) is
// rejected as bad framing, not misreported as an oversized body, and is
// never forwarded.
#[tokio::test]
async fn test_truncated_body_is_rejected_as_framing() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    let mut stream = tokio::net::TcpStream::connect(proxy.addr).await.unwrap();
    stream
        .write_all(
            b"POST /mcp HTTP/1.1\r\nhost: proxy\r\ncontent-length: 100\r\n\
              content-type: application/json\r\nconnection: close\r\n\r\n{\"jsonrpc\"",
        )
        .await
        .unwrap();
    stream.shutdown().await.unwrap();
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response).await;
    let response = String::from_utf8_lossy(&response);
    assert!(
        response.starts_with("HTTP/1.1 400"),
        "truncated body was not rejected as framing: {response}"
    );
    wait_for_audit_detail(&proxy.audit_path, "reason=incomplete_body").await;
    assert!(!audit_text(&proxy.audit_path).contains("reason=stream_limit"));
    assert!(upstream.received().is_empty());
}

/// 0-byte body. Unsigned, it fails the envelope check. Validly signed, it
/// fails the JSON-RPC check (`body_not_json`). It is never forwarded.
#[tokio::test]
async fn test_zero_byte_body_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    let (status, body) = post(proxy.addr, &[], b"").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("envelope_headers_missing"), "{body}");

    let headers = sign_headers(&keypair, b"");
    let (status, body) = post(proxy.addr, &headers, b"").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("jsonrpc_method_denied"), "{body}");
    assert!(body.contains("reason=body_not_json"), "{body}");
    assert!(upstream.received().is_empty());
}
