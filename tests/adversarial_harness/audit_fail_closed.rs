use std::process::Stdio;
use std::time::{Duration, Instant};

use hyper::StatusCode;

use super::helpers::*;

#[tokio::test]
async fn test_tampered_audit_log_blocks_proxy_startup() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let audit_path = {
        let proxy = start_proxy(dir.path(), &upstream, &[]);
        for seed in [1u8, 2u8] {
            let nonce = hex::encode([seed; 16]);
            let headers = sign_headers_with_nonce(&keypair, BODY, &nonce);
            let (status, _) = post(proxy.addr, &headers, BODY).await;
            assert_eq!(status, StatusCode::OK);
            let (status, _) = post(proxy.addr, &headers, BODY).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
        }
        wait_until_audited(&proxy.audit_path, 2).await;
        verify_chain(&proxy.audit_path).unwrap();

        let lines: Vec<String> = audit_text(&proxy.audit_path)
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(lines.len(), 2);
        std::fs::write(&proxy.audit_path, format!("{}\n{}\n", lines[1], lines[0])).unwrap();
        proxy.audit_path.clone()
    };

    assert!(
        verify_chain(&audit_path).is_err(),
        "reordered audit lines still verified"
    );

    let mut child = std::process::Command::new(BIN)
        .arg("proxy")
        .arg("--policy")
        .arg(dir.path().join("policy.toml"))
        .arg("--listen")
        .arg("127.0.0.1:0")
        .arg("--upstream")
        .arg(format!("https://127.0.0.1:{}", upstream.addr.port()))
        .arg("--audit-log")
        .arg(&audit_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn q-sentinel with tampered audit log");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(!status.success(), "proxy started on a tampered audit chain");
            let stderr = child
                .stderr
                .take()
                .map(std::io::read_to_string)
                .and_then(Result::ok)
                .unwrap_or_default();
            assert!(
                stderr.contains("audit chain broken"),
                "unexpected startup failure: {stderr}"
            );
            break;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("proxy did not reject the tampered audit log");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[tokio::test]
async fn test_blank_audit_line_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    let headers = sign_headers(&keypair, BODY);
    let (status, _) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    wait_until_audited(&proxy.audit_path, 1).await;

    let mut text = audit_text(&proxy.audit_path);
    text.push('\n');
    std::fs::write(&proxy.audit_path, text).unwrap();

    let output = std::process::Command::new(BIN)
        .arg("audit-check")
        .arg("--log")
        .arg(&proxy.audit_path)
        .output()
        .unwrap();
    assert!(!output.status.success(), "blank line was accepted");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("blank line"),
        "unexpected audit-check failure: {stderr}"
    );
}

#[tokio::test]
async fn test_audit_check_requires_matching_anchor() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    let headers = sign_headers(&keypair, BODY);
    let (status, _) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    wait_until_audited(&proxy.audit_path, 1).await;
    let anchor = verify_chain(&proxy.audit_path).unwrap().last_hash;

    let ok = std::process::Command::new(BIN)
        .arg("audit-check")
        .arg("--log")
        .arg(&proxy.audit_path)
        .arg("--expect-hash")
        .arg(&anchor)
        .output()
        .unwrap();
    assert!(ok.status.success(), "valid anchor was rejected");

    let bad = std::process::Command::new(BIN)
        .arg("audit-check")
        .arg("--log")
        .arg(&proxy.audit_path)
        .arg("--expect-hash")
        .arg("00".repeat(32))
        .output()
        .unwrap();
    assert!(!bad.status.success(), "wrong anchor was accepted");
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(
        stderr.contains("anchor"),
        "unexpected anchor failure: {stderr}"
    );
}
