use hyper::StatusCode;

use super::helpers::*;

#[tokio::test]
async fn test_blocks_classical_tls_downgrade() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), false).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    let headers = sign_headers(&keypair, BODY);
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "response: {response}");
    assert!(
        response.contains("tls_downgrade_blocked"),
        "response: {response}"
    );

    assert!(
        upstream.received().is_empty(),
        "payload reached a classical-only upstream"
    );
    wait_until_audited(&proxy.audit_path, 1).await;
    assert_eq!(
        audit_events(&proxy.audit_path),
        vec!["tls_downgrade_blocked"]
    );
    verify_chain(&proxy.audit_path).unwrap();

    let metrics = get_metrics(proxy.addr).await;
    assert_eq!(
        metric(
            &metrics,
            "qsentinel_downgrade_blocks_total{reason=\"negotiated_group\"}"
        ),
        1
    );
    assert_eq!(
        metric(&metrics, "qsentinel_requests_total{outcome=\"downgrade\"}"),
        1
    );
}

#[tokio::test]
async fn test_mismatched_upstream_ca_fails_handshake() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let other_dir = tempfile::tempdir().unwrap();
    let (other_ca, _) = build_tls(other_dir.path(), true);
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy_with_ca(dir.path(), &upstream, &[], "", &other_ca);

    let headers = sign_headers(&keypair, BODY);
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "response: {response}");
    assert!(response.contains("tls_handshake_failed"));

    assert!(upstream.received().is_empty());
    wait_for_audit_detail(&proxy.audit_path, "tls_handshake_failed").await;
    verify_chain(&proxy.audit_path).unwrap();
}

/// Positive control for `test_blocks_classical_tls_downgrade`: the same
/// classical-only upstream is reachable when, and only when, the policy opts
/// in with `allow_classical_fallback = true`. Without this, a broken
/// classical TLS path would also make the downgrade test pass.
#[tokio::test]
async fn test_classical_upstream_needs_explicit_policy_opt_in() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), false).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy_with(
        dir.path(),
        &upstream,
        &[],
        "allow_classical_fallback = true\n",
    );

    let headers = sign_headers(&keypair, BODY);
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::OK, "response: {response}");
    assert_eq!(upstream.received().len(), 1);
    let metrics = get_metrics(proxy.addr).await;
    assert_eq!(
        metric(
            &metrics,
            "qsentinel_downgrade_blocks_total{reason=\"negotiated_group\"}"
        ),
        0
    );
}
