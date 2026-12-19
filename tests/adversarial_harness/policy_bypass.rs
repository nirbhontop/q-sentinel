use std::process::Stdio;
use std::time::{Duration, Instant};

use hyper::StatusCode;

use super::helpers::*;

#[tokio::test]
async fn test_blocks_unapproved_path_before_verification() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    // Validly signed for /admin, but /admin is outside the default allowlist.
    let headers = sign_request(
        &keypair,
        "POST",
        "/admin",
        "",
        "application/json",
        crypto::unix_now().unwrap(),
        BODY,
    );
    let (status, response) = post_custom(
        proxy.addr,
        "/admin",
        None,
        "application/json",
        &headers,
        BODY,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "response: {response}");
    assert!(response.contains("path_not_allowed"));

    assert!(upstream.received().is_empty());
    wait_until_audited(&proxy.audit_path, 1).await;
    assert_eq!(audit_events(&proxy.audit_path), vec!["path_not_allowed"]);
    verify_chain(&proxy.audit_path).unwrap();
}

#[tokio::test]
async fn test_explicit_path_allowlist_permits_listed_endpoint() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy_with(
        dir.path(),
        &upstream,
        &[],
        "allowed_paths = [\"/mcp\", \"/rpc\"]\n",
    );

    let headers = sign_request(
        &keypair,
        "POST",
        "/rpc",
        "",
        "application/json",
        crypto::unix_now().unwrap(),
        BODY,
    );
    let (status, response) =
        post_custom(proxy.addr, "/rpc", None, "application/json", &headers, BODY).await;
    assert_eq!(status, StatusCode::OK, "response: {response}");
    assert_eq!(upstream.received().len(), 1);
}

#[tokio::test]
async fn test_blocks_revoked_key() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let _trusted = run_keygen(dir.path());
    let rogue = EnvelopeKeypair::generate();
    let proxy = start_proxy(dir.path(), &upstream, &[rogue.fingerprint_sha3()]);

    let headers = sign_headers(&rogue, BODY);
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "response: {response}");
    assert!(response.contains("revoked_key"));

    assert!(upstream.received().is_empty());
    wait_until_audited(&proxy.audit_path, 1).await;
    assert_eq!(audit_events(&proxy.audit_path), vec!["revoked_key"]);
    verify_chain(&proxy.audit_path).unwrap();

    let status = std::process::Command::new(BIN)
        .arg("audit-check")
        .arg("--log")
        .arg(&proxy.audit_path)
        .status()
        .unwrap();
    assert!(status.success(), "audit-check rejected a valid chain");
}

#[tokio::test]
async fn test_key_allowlist_and_revocation_precedence() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let trusted = run_keygen(dir.path());
    let rogue = EnvelopeKeypair::generate();

    let allow_trusted = format!("allowed_key_sha3 = [\"{}\"]\n", trusted.fingerprint_sha3());
    let first_dir = dir.path().join("allowlist");
    {
        let proxy = start_proxy_with(&first_dir, &upstream, &[], &allow_trusted);
        let headers = sign_headers(&trusted, BODY);
        let (status, response) = post(proxy.addr, &headers, BODY).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "allowed key was blocked: {response}"
        );

        let headers = sign_headers(&rogue, BODY);
        let (status, response) = post(proxy.addr, &headers, BODY).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "response: {response}");
        assert!(response.contains("key_not_allowed"), "response: {response}");

        wait_until_audited(&proxy.audit_path, 1).await;
        assert_eq!(audit_events(&proxy.audit_path), vec!["key_not_allowed"]);
        verify_chain(&proxy.audit_path).unwrap();
    }

    let precedence = format!(
        "allowed_key_sha3 = [\"{}\", \"{}\"]\n",
        trusted.fingerprint_sha3(),
        rogue.fingerprint_sha3()
    );
    let second_dir = dir.path().join("precedence");
    {
        let proxy = start_proxy_with(
            &second_dir,
            &upstream,
            &[rogue.fingerprint_sha3()],
            &precedence,
        );
        let headers = sign_headers(&rogue, BODY);
        let (status, response) = post(proxy.addr, &headers, BODY).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "response: {response}");
        assert!(
            response.contains("revoked_key"),
            "revocation lost to allowlist: {response}"
        );

        let headers = sign_headers(&trusted, BODY);
        let (status, response) = post(proxy.addr, &headers, BODY).await;
        assert_eq!(status, StatusCode::OK, "response: {response}");

        wait_until_audited(&proxy.audit_path, 1).await;
        assert_eq!(audit_events(&proxy.audit_path), vec!["revoked_key"]);
        verify_chain(&proxy.audit_path).unwrap();
    }

    assert_eq!(upstream.received().len(), 2);
}

/// T: A1 / invariant 2 — `allowed_methods` is enforced after signature
/// verification. A validly-signed request for a non-listed method is blocked
/// with `jsonrpc_method_denied` before any upstream connection is opened.
#[tokio::test]
async fn test_blocks_jsonrpc_method_denied() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    // allowed_methods is left at the default; "admin/reset" is not in the list.
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    let denied_body = br#"{"jsonrpc":"2.0","id":1,"method":"admin/reset","params":{}}"#;
    let headers = sign_headers(&keypair, denied_body);
    let (status, response) = post(proxy.addr, &headers, denied_body).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "response: {response}");
    assert!(
        response.contains("jsonrpc_method_denied"),
        "unexpected response: {response}"
    );

    // Upstream must never see the denied request.
    assert!(upstream.received().is_empty());

    // Allowed method still passes.
    let allowed_body = br#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#;
    let headers = sign_headers(&keypair, allowed_body);
    let (status, response) = post(proxy.addr, &headers, allowed_body).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "allowed method was blocked: {response}"
    );

    wait_until_audited(&proxy.audit_path, 1).await;
    assert_eq!(
        audit_events(&proxy.audit_path),
        vec!["jsonrpc_method_denied"]
    );
    verify_chain(&proxy.audit_path).unwrap();

    let metrics = get_metrics(proxy.addr).await;
    assert_eq!(
        metric(
            &metrics,
            "qsentinel_requests_total{outcome=\"jsonrpc_method_denied\"}"
        ),
        1
    );
}

/// T: A5 / invariant 7 — `deployment_mode = "secure"` with an empty
/// `allowed_key_sha3` list must refuse to start rather than silently accepting
/// any key. This validates the fail-closed startup invariant.
#[tokio::test]
async fn test_secure_mode_empty_allowlist_refuses_startup() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    std::fs::create_dir_all(dir.path()).unwrap();
    let policy_path = dir.path().join("policy_secure.toml");
    // secure mode with no allowed keys — must be a startup error.
    std::fs::write(
        &policy_path,
        format!(
            "schema_version = 1\n\
             allow_classical_fallback = false\n\
             require_ml_dsa = true\n\
             replay_window_secs = 300\n\
             deployment_mode = \"secure\"\n\
             allowed_key_sha3 = []\n\
             upstream_ca_pem = \"{}\"\n",
            upstream.ca_pem.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();

    let mut child = std::process::Command::new(BIN)
        .arg("proxy")
        .arg("--policy")
        .arg(&policy_path)
        .arg("--listen")
        .arg("127.0.0.1:0")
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
            assert!(
                !status.success(),
                "secure mode with empty allowlist was accepted"
            );
            let stderr = child
                .stderr
                .take()
                .map(std::io::read_to_string)
                .and_then(Result::ok)
                .unwrap_or_default();
            assert!(
                stderr.contains("allowed_key_sha3") || stderr.contains("secure"),
                "unexpected refusal message: {stderr}"
            );
            return;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("proxy did not refuse secure mode with empty allowlist");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A validly signed request whose JSON-RPC method is 1.5 MB long is denied,
/// and the client-controlled method is capped (not written whole) in both the
/// response and the fsynced audit log. The chain still verifies.
#[tokio::test]
async fn test_oversized_denied_method_is_capped_in_audit() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"{}"}}"#,
        "a".repeat(1_500_000)
    );
    let headers = sign_headers(&keypair, body.as_bytes());
    let (status, response) = post(proxy.addr, &headers, body.as_bytes()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(response.contains("jsonrpc_method_denied"));
    assert!(
        response.len() < 4096,
        "response echoed {} bytes",
        response.len()
    );

    wait_for_audit_detail(&proxy.audit_path, "truncated").await;
    let size = std::fs::metadata(&proxy.audit_path).unwrap().len();
    assert!(size < 4096, "audit log grew to {size} bytes");
    verify_chain(&proxy.audit_path).unwrap();
    assert!(upstream.received().is_empty());
}
