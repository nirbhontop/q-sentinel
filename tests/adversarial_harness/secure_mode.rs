//! P0 controls, end to end through the real binary: secure mode as the
//! default, per-identity and per-tool authorization, and the JSON-RPC parse
//! that authorization and the upstream must agree on.

use hyper::StatusCode;

use super::helpers::*;

fn wal_line(dir: &std::path::Path) -> String {
    format!(
        "replay_state_path = \"{}\"\n",
        dir.join("replay.jsonl")
            .to_string_lossy()
            .replace('\\', "/")
    )
}

fn identity(name: &str, key: &str, rest: &str) -> String {
    format!("[[identity]]\nname = \"{name}\"\nkey_sha3 = \"{key}\"\n{rest}\n")
}

/// A policy file with no `deployment_mode` line gets secure mode, and a
/// minimal policy (no keys, no replay path) then refuses to start. One
/// weakening of an otherwise complete secure policy is refused too.
#[tokio::test]
async fn test_default_mode_is_secure_and_refuses_weak_startup() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let minimal =
        policy_toml(&upstream.ca_pem, &[], "").replace("deployment_mode = \"development\"\n", "");
    assert!(!minimal.contains("deployment_mode"));
    std::fs::write(dir.path().join("policy.toml"), &minimal).unwrap();
    expect_startup_refused(
        dir.path(),
        &upstream,
        "secure mode requires at least one trusted key",
    );

    let keypair = run_keygen(dir.path());
    let complete = format!(
        "deployment_mode = \"secure\"\n{}{}",
        wal_line(dir.path()),
        identity("a", &keypair.fingerprint_sha3(), "")
    );
    for (from, to, needle) in [
        (
            "require_ml_dsa = true",
            "require_ml_dsa = false",
            "require_ml_dsa = true",
        ),
        (
            "allow_classical_fallback = false",
            "allow_classical_fallback = true",
            "allow_classical_fallback = false",
        ),
    ] {
        let text = policy_toml(&upstream.ca_pem, &[], &complete).replace(from, to);
        std::fs::write(dir.path().join("policy.toml"), &text).unwrap();
        expect_startup_refused(dir.path(), &upstream, needle);
    }
    let no_wal = complete.replace(&wal_line(dir.path()), "");
    std::fs::write(
        dir.path().join("policy.toml"),
        policy_toml(&upstream.ca_pem, &[], &no_wal),
    )
    .unwrap();
    expect_startup_refused(dir.path(), &upstream, "replay_state_path");
    assert!(upstream.received().is_empty());
}

/// Two identities with different grants, plus an untrusted key. Only the
/// two permitted requests reach the upstream, byte for byte.
#[tokio::test]
async fn test_secure_mode_per_identity_and_per_tool_authorization() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let reader = run_keygen(&dir.path().join("reader"));
    let pinger = run_keygen(&dir.path().join("pinger"));
    let outsider = run_keygen(&dir.path().join("outsider"));
    let extra = format!(
        "deployment_mode = \"secure\"\n{}{}{}",
        wal_line(dir.path()),
        identity(
            "reader",
            &reader.fingerprint_sha3(),
            "allowed_tools = [\"read_file\"]"
        ),
        identity(
            "pinger",
            &pinger.fingerprint_sha3(),
            "allowed_methods = [\"ping\"]"
        ),
    );
    let proxy = start_proxy_with(dir.path(), &upstream, &[], &extra);

    let call = |tool: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{tool}","arguments":{{}}}}}}"#
        )
    };
    let ping = br#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#.to_vec();
    let list = br#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#.to_vec();
    let allowed_call = call("read_file").into_bytes();
    let denied_call = call("delete_everything").into_bytes();

    let cases: [(&crypto::EnvelopeKeypair, &[u8], StatusCode, &str); 5] = [
        (&reader, &allowed_call, StatusCode::OK, ""),
        (
            &reader,
            &denied_call,
            StatusCode::FORBIDDEN,
            "tool=delete_everything identity=reader",
        ),
        (
            &pinger,
            &list,
            StatusCode::FORBIDDEN,
            "method=tools/list identity=pinger",
        ),
        (&pinger, &ping, StatusCode::OK, ""),
        (&outsider, &ping, StatusCode::FORBIDDEN, "key_not_allowed"),
    ];
    for (keypair, body, expected, needle) in cases {
        let headers = sign_headers(keypair, body);
        let (status, response) = post(proxy.addr, &headers, body).await;
        assert_eq!(
            status,
            expected,
            "{}: {response}",
            String::from_utf8_lossy(body)
        );
        assert!(response.contains(needle), "{response}");
    }

    assert_eq!(upstream.received(), vec![allowed_call, ping]);
    let metrics = get_metrics(proxy.addr).await;
    assert_eq!(
        metric(
            &metrics,
            "qsentinel_requests_total{outcome=\"jsonrpc_tool_denied\"}"
        ),
        1
    );
    assert_eq!(
        metric(
            &metrics,
            "qsentinel_requests_total{outcome=\"jsonrpc_method_denied\"}"
        ),
        1
    );
    assert_eq!(
        audit_events(&proxy.audit_path),
        vec![
            "jsonrpc_tool_denied",
            "jsonrpc_method_denied",
            "key_not_allowed"
        ]
    );
    verify_chain(&proxy.audit_path).unwrap();
}

/// Duplicate keys would let authorization and the upstream see different
/// requests. Each body below is validly signed, so only the parse stops it.
#[tokio::test]
async fn test_duplicate_key_smuggling_is_blocked() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy_with(
        dir.path(),
        &upstream,
        &[],
        "allowed_methods = [\"tools/list\", \"tools/call\"]\nallowed_tools = [\"safe\"]\n",
    );

    for body in [
        // serde_json alone would authorize the last value, `tools/list`.
        r#"{"jsonrpc":"2.0","id":1,"method":"admin/reset","method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"admin/reset","meth\u006fd":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"evil","name":"safe"}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"safe","arguments":{"path":"/tmp","path":"/etc"}}}"#,
    ] {
        let headers = sign_headers(&keypair, body.as_bytes());
        let (status, response) = post(proxy.addr, &headers, body.as_bytes()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}: {response}");
        assert!(
            response.contains("reason=duplicate_key"),
            "{body}: {response}"
        );
    }
    // Positive control: the unambiguous form of the allowed call passes.
    let good = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"safe"}}"#;
    let (status, response) = post(proxy.addr, &sign_headers(&keypair, good), good).await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(upstream.received(), vec![good.to_vec()]);
}

/// Only `application/json` (optionally `charset=utf-8`) is forwarded. A
/// validly signed `text/plain` or UTF-16 body is refused, and so is a second
/// `Content-Type` header, since every value would be forwarded.
#[tokio::test]
async fn test_only_one_json_content_type_is_forwarded() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);
    let now = crypto::unix_now().unwrap();

    for content_type in [
        "text/plain",
        "application/json; charset=utf-16",
        "application/jsonx",
    ] {
        let headers = sign_request(&keypair, "POST", "/mcp", "", content_type, now, BODY);
        let (status, response) =
            post_custom(proxy.addr, "/mcp", None, content_type, &headers, BODY).await;
        assert_eq!(
            status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{content_type}: {response}"
        );
        assert!(response.contains("content_type_rejected"), "{response}");
    }
    let content_type = "Application/JSON; charset=\"UTF-8\"";
    let headers = sign_request(&keypair, "POST", "/mcp", "", content_type, now, BODY);
    let (status, response) =
        post_custom(proxy.addr, "/mcp", None, content_type, &headers, BODY).await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(upstream.received().len(), 1);
    drop(proxy);

    // Without signatures (development only) the duplicate-header check is the
    // only thing standing between a second Content-Type and the upstream.
    let unsigned = dir.path().join("unsigned");
    let proxy = start_proxy_with(&unsigned, &upstream, &[], "require_ml_dsa = false\n");
    let body = std::str::from_utf8(BODY).unwrap();
    let response = raw_request(
        proxy.addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nhost: x\r\ncontent-type: application/json\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 415"), "{response}");
    assert_eq!(upstream.received().len(), 1);
}
