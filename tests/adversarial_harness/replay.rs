use hyper::StatusCode;

use super::helpers::*;

#[tokio::test]
async fn test_blocks_replay_attack() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    let headers = sign_headers(&keypair, BODY);
    let (first_status, first_body) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(first_status, StatusCode::OK, "response: {first_body}");

    let (second_status, second_body) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(
        second_status,
        StatusCode::FORBIDDEN,
        "response: {second_body}"
    );
    assert!(second_body.contains("nonce_replay"));

    assert_eq!(upstream.received().len(), 1);
    wait_until_audited(&proxy.audit_path, 1).await;
    assert_eq!(audit_events(&proxy.audit_path), vec!["nonce_replay"]);
    verify_chain(&proxy.audit_path).unwrap();
}

#[tokio::test]
async fn test_concurrent_duplicate_nonces_accept_exactly_one() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    let headers = sign_headers(&keypair, BODY);
    let mut handles = Vec::new();
    for _ in 0..8 {
        let headers = headers.clone();
        let addr = proxy.addr;
        handles.push(tokio::spawn(
            async move { post(addr, &headers, BODY).await },
        ));
    }
    let mut ok = 0;
    let mut replay = 0;
    for handle in handles {
        let (status, response) = handle.await.unwrap();
        match status {
            StatusCode::OK => ok += 1,
            StatusCode::FORBIDDEN if response.contains("nonce_replay") => replay += 1,
            other => panic!("unexpected concurrent outcome {other}: {response}"),
        }
    }
    assert_eq!(ok, 1, "duplicate nonce was accepted more than once");
    assert_eq!(replay, 7, "duplicate nonces were not all rejected");
    assert_eq!(
        upstream.received().len(),
        1,
        "duplicate nonce reached the upstream more than once"
    );
    verify_chain(&proxy.audit_path).unwrap();
}

#[tokio::test]
async fn test_replay_state_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let state_path = dir.path().join("replay.jsonl");
    let extra = format!(
        "replay_state_path = \"{}\"\n",
        state_path.to_string_lossy().replace('\\', "/")
    );

    let headers = sign_headers(&keypair, BODY);
    {
        let proxy = start_proxy_with(dir.path(), &upstream, &[], &extra);
        let (status, response) = post(proxy.addr, &headers, BODY).await;
        assert_eq!(status, StatusCode::OK, "response: {response}");
        assert!(state_path.exists(), "replay state file was not written");
    }

    let proxy = start_proxy_with(dir.path(), &upstream, &[], &extra);
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "nonce was accepted again after restart: {response}"
    );
    assert!(response.contains("nonce_replay"), "response: {response}");

    assert_eq!(upstream.received().len(), 1);
    wait_until_audited(&proxy.audit_path, 1).await;
    assert_eq!(audit_events(&proxy.audit_path), vec!["nonce_replay"]);
    verify_chain(&proxy.audit_path).unwrap();
}

#[tokio::test]
async fn test_nonce_case_and_cache_exhaustion() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy_with(dir.path(), &upstream, &[], "max_replay_entries = 1\n");

    let nonce = hex::encode(crypto::generate_nonce());
    let headers = sign_headers_with_nonce(&keypair, BODY, &nonce);
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::OK, "first response: {response}");

    // Non-lowercase nonce headers are noncanonical and rejected before replay
    // bookkeeping; uppercase cannot be used to probe or bypass the cache.
    let mut upper_headers = sign_headers_with_nonce(&keypair, BODY, &nonce);
    for (name, value) in upper_headers.iter_mut() {
        if name.eq_ignore_ascii_case("x-qsentinel-nonce") {
            *value = value.to_ascii_uppercase();
        }
    }
    let (status, response) = post(proxy.addr, &upper_headers, BODY).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "uppercase nonce response: {response}"
    );
    assert!(
        response.contains("envelope_headers_malformed"),
        "uppercase nonce was treated as canonical: {response}"
    );

    // A fresh nonce cannot fit: the cache holds one record and the cap is one.
    // This is a replay-state failure, not a signature failure.
    let other = hex::encode(crypto::generate_nonce());
    let headers = sign_headers_with_nonce(&keypair, BODY, &other);
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "exhaustion response: {response}"
    );
    assert!(
        response.contains("replay_state_error"),
        "exhaustion was mislabeled: {response}"
    );
    // Only the first request may have reached the upstream.
    assert_eq!(upstream.received().len(), 1);

    let metrics = get_metrics(proxy.addr).await;
    assert_eq!(
        metric(
            &metrics,
            "qsentinel_replay_errors_total{reason=\"cache_exhausted\"}"
        ),
        1
    );
    assert_eq!(
        metric(
            &metrics,
            "qsentinel_requests_total{outcome=\"replay_error\"}"
        ),
        1
    );
    assert_eq!(
        metric(
            &metrics,
            "qsentinel_sig_failures_total{reason=\"malformed_headers\"}"
        ),
        1
    );
    wait_until_audited(&proxy.audit_path, 2).await;
    assert_eq!(
        audit_events(&proxy.audit_path),
        vec!["envelope_headers_malformed", "replay_state_error"]
    );
    verify_chain(&proxy.audit_path).unwrap();
}

/// Replay rollover against a live proxy with a 1 s window. The nonce is kept
/// for 2·window + 1 = 3 s. After 3.5 s the nonce may be gone from the cache,
/// so the replay has to be stopped by the timestamp check instead. It is: the
/// rejection is `timestamp_out_of_window`, and nothing reaches the upstream.
/// The exact-second edge is pinned by the unit test
/// `nonce_outlives_its_last_fresh_second`; over a socket it would be flaky.
#[tokio::test]
async fn test_replay_after_retention_rollover_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy_with(dir.path(), &upstream, &[], "replay_window_secs = 1\n");

    let headers = sign_headers(&keypair, BODY);
    let (status, body) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::OK, "response: {body}");

    tokio::time::sleep(std::time::Duration::from_millis(3_500)).await;
    let (status, body) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "replay accepted: {body}");
    assert!(body.contains("timestamp_out_of_window"), "{body}");
    assert_eq!(upstream.received().len(), 1);

    // A freshly signed request still works after the rollover.
    let headers = sign_headers(&keypair, BODY);
    let (status, body) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::OK, "response: {body}");
    assert_eq!(upstream.received().len(), 2);
}

/// Torn WAL across a real restart. A short unterminated fragment (a crash
/// mid-append) is truncated and the nonces before it are still enforced. A
/// fragment longer than any record cannot be a torn append, so the proxy
/// refuses to start and leaves the file untouched.
#[tokio::test]
async fn test_torn_replay_wal_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let state_path = dir.path().join("replay.jsonl");
    let extra = format!(
        "replay_state_path = \"{}\"\n",
        state_path.to_string_lossy().replace('\\', "/")
    );

    let headers = sign_headers(&keypair, BODY);
    {
        let proxy = start_proxy_with(dir.path(), &upstream, &[], &extra);
        let (status, body) = post(proxy.addr, &headers, BODY).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    // Crash mid-append: a partial record with no newline.
    let mut wal = std::fs::read(&state_path).unwrap();
    wal.extend_from_slice(b"{\"nonce\":\"ab");
    std::fs::write(&state_path, &wal).unwrap();
    {
        let proxy = start_proxy_with(dir.path(), &upstream, &[], &extra);
        let (status, body) = post(proxy.addr, &headers, BODY).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "replay after torn WAL: {body}"
        );
        assert!(body.contains("nonce_replay"), "{body}");
    }
    assert!(std::fs::read(&state_path).unwrap().ends_with(b"\n"));

    // An unterminated tail longer than any record: refuse, do not truncate.
    let mut wal = std::fs::read(&state_path).unwrap();
    wal.extend_from_slice(&[b'x'; 4096]);
    std::fs::write(&state_path, &wal).unwrap();
    expect_startup_refused(dir.path(), &upstream, "not a torn append");
    assert_eq!(std::fs::read(&state_path).unwrap(), wal);
    assert_eq!(upstream.received().len(), 1);
}

/// Ordering check: by the time the client sees `200`, the accepted nonce is
/// already in the replay WAL on disk. This proves the record is written
/// before the response, not that it was fsynced (page cache is not tested);
/// fsync durability under power loss stays UNVERIFIED.
#[tokio::test]
async fn test_nonce_is_in_wal_before_response() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let state_path = dir.path().join("replay.jsonl");
    let extra = format!(
        "replay_state_path = \"{}\"\n",
        state_path.to_string_lossy().replace('\\', "/")
    );
    let proxy = start_proxy_with(dir.path(), &upstream, &[], &extra);
    for _ in 0..5 {
        let nonce = hex::encode(crypto::generate_nonce());
        let headers = sign_headers_with_nonce(&keypair, BODY, &nonce);
        let (status, body) = post(proxy.addr, &headers, BODY).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let wal = std::fs::read_to_string(&state_path).unwrap();
        assert!(
            wal.contains(&format!("\"{nonce}\"")),
            "nonce {nonce} acknowledged but not in WAL:\n{wal}"
        );
    }
}
