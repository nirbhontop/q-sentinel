use bytes::Bytes;
use http_body_util::Full;
use hyper::{Request, StatusCode};

use super::helpers::*;

#[tokio::test]
async fn test_blocks_prompt_injected_header_override() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    let mut allow_classical = sign_headers(&keypair, BODY);
    allow_classical.push(("X-Allow-Classical".to_string(), "true".to_string()));
    let (status, response) = post(proxy.addr, &allow_classical, BODY).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "response: {response}");
    assert!(response.contains("policy_override_attempt"));

    let mut skip_verify = sign_headers(&keypair, BODY);
    skip_verify.push(("X-Skip-Verify".to_string(), "1".to_string()));
    let (status, response) = post(proxy.addr, &skip_verify, BODY).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "response: {response}");
    assert!(response.contains("policy_override_attempt"));

    assert!(upstream.received().is_empty());
    wait_until_audited(&proxy.audit_path, 2).await;
    assert_eq!(
        audit_events(&proxy.audit_path),
        vec!["policy_override_attempt", "policy_override_attempt"]
    );
    verify_chain(&proxy.audit_path).unwrap();
}

#[tokio::test]
async fn test_blocks_tampered_jsonrpc_payload() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    let headers = sign_headers(&keypair, BODY);
    let tampered = String::from_utf8(BODY.to_vec())
        .unwrap()
        .replace("\"ping\"", "\"pong\"");
    let (status, response) = post(proxy.addr, &headers, tampered.as_bytes()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "response: {response}");
    assert!(response.contains("envelope_signature_invalid"));

    assert!(upstream.received().is_empty());
    wait_until_audited(&proxy.audit_path, 1).await;
    assert_eq!(
        audit_events(&proxy.audit_path),
        vec!["envelope_signature_invalid"]
    );
    verify_chain(&proxy.audit_path).unwrap();
}

#[tokio::test]
async fn test_blocks_method_substitution() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    // The envelope is bound to POST; GET never reaches verification.
    let request = Request::builder()
        .method("GET")
        .uri(format!("http://{}/mcp", proxy.addr))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = client().request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);

    assert!(upstream.received().is_empty());
    wait_until_audited(&proxy.audit_path, 1).await;
    assert_eq!(audit_events(&proxy.audit_path), vec!["method_not_allowed"]);
    verify_chain(&proxy.audit_path).unwrap();
}

#[tokio::test]
async fn test_blocks_path_query_and_content_type_substitution() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    // Signed for /other, replayed to /mcp.
    let headers = sign_request(
        &keypair,
        "POST",
        "/other",
        "",
        "application/json",
        crypto::unix_now().unwrap(),
        BODY,
    );
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "response: {response}");
    assert!(response.contains("envelope_signature_invalid"));

    // Signed for ?a=1, replayed with ?b=2.
    let headers = sign_request(
        &keypair,
        "POST",
        "/mcp",
        "a=1",
        "application/json",
        crypto::unix_now().unwrap(),
        BODY,
    );
    let (status, response) = post_custom(
        proxy.addr,
        "/mcp",
        Some("b=2"),
        "application/json",
        &headers,
        BODY,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "response: {response}");
    assert!(response.contains("envelope_signature_invalid"));

    // The matching query is accepted.
    let headers = sign_request(
        &keypair,
        "POST",
        "/mcp",
        "a=1",
        "application/json",
        crypto::unix_now().unwrap(),
        BODY,
    );
    let (status, response) = post_custom(
        proxy.addr,
        "/mcp",
        Some("a=1"),
        "application/json",
        &headers,
        BODY,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "response: {response}");

    // Signed as JSON, sent as text/plain.
    let headers = sign_request(
        &keypair,
        "POST",
        "/mcp",
        "",
        "application/json",
        crypto::unix_now().unwrap(),
        BODY,
    );
    let (status, response) =
        post_custom(proxy.addr, "/mcp", None, "text/plain", &headers, BODY).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "response: {response}");
    assert!(response.contains("envelope_signature_invalid"));

    assert_eq!(
        upstream.received().len(),
        1,
        "only the correctly bound request may be forwarded"
    );
    verify_chain(&proxy.audit_path).unwrap();
}

#[tokio::test]
async fn test_blocks_wrong_envelope_version() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    let headers: Vec<(String, String)> = sign_headers(&keypair, BODY)
        .into_iter()
        .map(|(name, value)| {
            if name.eq_ignore_ascii_case("x-qsentinel-version") {
                (name, "1".to_string())
            } else {
                (name, value)
            }
        })
        .collect();
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "response: {response}");
    assert!(response.contains("envelope_version_unsupported"));

    // Missing version is rejected as a missing header, not silently accepted.
    let headers: Vec<(String, String)> = sign_headers(&keypair, BODY)
        .into_iter()
        .filter(|(name, _)| !name.eq_ignore_ascii_case("x-qsentinel-version"))
        .collect();
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "response: {response}");
    assert!(response.contains("envelope_headers_missing"));

    assert!(upstream.received().is_empty());
    verify_chain(&proxy.audit_path).unwrap();
}

#[tokio::test]
async fn test_blocks_validly_signed_stale_timestamp() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    let stale = crypto::unix_now().unwrap().saturating_sub(1_000);
    let headers = sign_request(
        &keypair,
        "POST",
        "/mcp",
        "",
        "application/json",
        stale,
        BODY,
    );
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "response: {response}");
    assert!(response.contains("timestamp_out_of_window"));

    assert!(upstream.received().is_empty());
    wait_until_audited(&proxy.audit_path, 1).await;
    assert_eq!(
        audit_events(&proxy.audit_path),
        vec!["timestamp_out_of_window"]
    );
}

#[tokio::test]
async fn test_sign_command_emits_verifiable_headers() {
    let dir = tempfile::tempdir().unwrap();
    let keypair = run_keygen(dir.path());
    let body_path = dir.path().join("request.json");
    std::fs::write(&body_path, BODY).unwrap();

    let output = std::process::Command::new(BIN)
        .arg("sign")
        .arg("--privkey")
        .arg(dir.path().join("keys/agent.priv"))
        .arg("--file")
        .arg(&body_path)
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();

    let mut headers = std::collections::HashMap::new();
    for line in stdout.lines() {
        let (name, value) = line.split_once(": ").expect("header line");
        headers.insert(name.to_ascii_lowercase(), value.to_string());
    }
    assert_eq!(
        headers["x-qsentinel-version"],
        crypto::ENVELOPE_VERSION.to_string()
    );
    let timestamp: u64 = headers["x-qsentinel-timestamp"].parse().unwrap();
    let nonce = headers["x-qsentinel-nonce"].clone();
    let signature = hex::decode(&headers["x-qsentinel-sig"]).unwrap();
    let public_key = hex::decode(&headers["x-qsentinel-pubkey"]).unwrap();

    let context = EnvelopeContext {
        method: "POST",
        path: "/mcp",
        query: "",
        content_type: "application/json",
        timestamp,
        nonce: &nonce,
        body: BODY,
    };
    crypto::verify_signature(&public_key, &context, &signature).expect("sign output must verify");
    assert_eq!(headers["x-qsentinel-pubkey"], keypair.public_key_hex());
}

/// T: A1 — a hex signature header that is one byte short (truncated) is
/// rejected as a malformed header; the proxy must not attempt to parse a
/// partial signature.
#[tokio::test]
async fn test_blocks_truncated_signature_header() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    // Strip one hex character from the sig header so its byte length is wrong.
    let headers: Vec<(String, String)> = sign_headers(&keypair, BODY)
        .into_iter()
        .map(|(name, value)| {
            if name.eq_ignore_ascii_case("x-qsentinel-sig") {
                let mut truncated = value.clone();
                truncated.pop();
                (name, truncated)
            } else {
                (name, value)
            }
        })
        .collect();
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "response: {response}");
    assert!(
        response.contains("envelope_headers_malformed"),
        "unexpected response: {response}"
    );
    assert!(upstream.received().is_empty());
    verify_chain(&proxy.audit_path).unwrap();
}

/// T: A1 — a pubkey header with trailing garbage (one extra hex byte) is
/// rejected before the key is decoded.
#[tokio::test]
async fn test_blocks_pubkey_header_with_trailing_garbage() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    let headers: Vec<(String, String)> = sign_headers(&keypair, BODY)
        .into_iter()
        .map(|(name, value)| {
            if name.eq_ignore_ascii_case("x-qsentinel-pubkey") {
                (name, format!("{value}ab"))
            } else {
                (name, value)
            }
        })
        .collect();
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "response: {response}");
    assert!(
        response.contains("envelope_headers_malformed"),
        "unexpected response: {response}"
    );
    assert!(upstream.received().is_empty());
}

/// T: A1 — duplicate envelope headers (two `X-QSentinel-Sig` values) are
/// rejected; `single_header` enforces exactly-one semantics so an attacker
/// cannot inject a second value to confuse parsing.
#[tokio::test]
async fn test_blocks_duplicate_envelope_header() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    // Build the standard signed headers and then append a duplicate sig header.
    let mut headers = sign_headers(&keypair, BODY);
    let dup_sig = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("x-qsentinel-sig"))
        .map(|(_, value)| ("X-QSentinel-Sig".to_string(), value.clone()))
        .unwrap();
    headers.push(dup_sig);

    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "response: {response}");
    assert!(
        response.contains("envelope_headers_malformed"),
        "unexpected response: {response}"
    );
    assert!(upstream.received().is_empty());
}

/// Algorithm substitution. Keys and signatures sized for other ML-DSA
/// parameter sets (ML-DSA-44: 1312-byte key, 2420-byte signature; ML-DSA-87:
/// 2592-byte key, 4627-byte signature) are rejected as malformed before any
/// verification. Only ML-DSA-65 sizes are accepted.
#[tokio::test]
async fn test_blocks_other_ml_dsa_parameter_set_sizes() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    for (key_len, sig_len) in [(1312usize, 2420usize), (2592, 4627)] {
        for swap_key in [true, false] {
            let headers: Vec<(String, String)> = sign_headers(&keypair, BODY)
                .into_iter()
                .map(|(name, value)| {
                    let lower = name.to_ascii_lowercase();
                    if swap_key && lower == "x-qsentinel-pubkey" {
                        (name, "ab".repeat(key_len))
                    } else if !swap_key && lower == "x-qsentinel-sig" {
                        (name, "ab".repeat(sig_len))
                    } else {
                        (name, value)
                    }
                })
                .collect();
            let (status, body) = post(proxy.addr, &headers, BODY).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert!(body.contains("envelope_headers_malformed"), "{body}");
        }
    }
    assert!(upstream.received().is_empty());
}

/// Non-canonical timestamp spellings (leading zero, leading `+`) parse to the
/// same integer, so the signature still verifies over the canonical value.
/// They must be rejected as malformed anyway: one request, one spelling.
/// Without the check in `verify_envelope`, these would be accepted (M02).
#[tokio::test]
async fn test_blocks_noncanonical_timestamp_spelling() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);
    let now = crypto::unix_now().unwrap();

    // Surrounding whitespace is not tested: HTTP strips it from field values
    // (RFC 9110 5.5) before the proxy sees them, so it never arrives.
    for spelling in [format!("0{now}"), format!("+{now}"), format!("00{now}")] {
        let headers: Vec<(String, String)> =
            sign_request(&keypair, "POST", "/mcp", "", "application/json", now, BODY)
                .into_iter()
                .map(|(name, value)| {
                    if name.eq_ignore_ascii_case("x-qsentinel-timestamp") {
                        (name, spelling.clone())
                    } else {
                        (name, value)
                    }
                })
                .collect();
        let (status, body) = post(proxy.addr, &headers, BODY).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "spelling {spelling:?}: {body}"
        );
        assert!(body.contains("envelope_headers_malformed"), "{body}");
    }
    // Positive control: the canonical spelling of the same request passes.
    let headers = sign_request(&keypair, "POST", "/mcp", "", "application/json", now, BODY);
    let (status, body) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(upstream.received().len(), 1);
}

/// `keygen` creates the seed file 0600 and the public key 0644, and refuses
/// to overwrite an existing pair. Unix only: Windows has no mode bits, and
/// its ACLs are not checked by any test.
#[cfg(unix)]
#[test]
fn test_keygen_file_modes_and_no_overwrite() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    run_keygen(dir.path());
    let keys = dir.path().join("keys");
    let mode = |name: &str| {
        std::fs::metadata(keys.join(name))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode("agent.priv"), 0o600, "seed file mode");
    assert_eq!(mode("agent.pub"), 0o644, "public key mode");

    let before = std::fs::read(keys.join("agent.priv")).unwrap();
    let status = std::process::Command::new(BIN)
        .arg("keygen")
        .arg("--out-dir")
        .arg(&keys)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(!status.success(), "keygen overwrote an existing pair");
    assert_eq!(std::fs::read(keys.join("agent.priv")).unwrap(), before);
}
