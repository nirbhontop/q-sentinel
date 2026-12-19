//! Latency measurement, not a pass/fail test. Ignored by default; run with
//!
//!     cargo test --release --test adversarial_harness -- --ignored --exact \
//!         latency::measure_request_latency --nocapture
//!
//! Every request is pre-signed, so the client's signing time is not counted.
//! All traffic is on loopback on one machine: these numbers are the proxy's
//! own cost plus a loopback TLS hop, not a network deployment.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::StatusCode;

use super::helpers::*;

const N: usize = 1000;
const WARMUP: usize = 50;

fn report(label: &str, mut samples: Vec<Duration>) {
    samples.sort();
    let pct = |p: f64| samples[((samples.len() as f64 * p) as usize).min(samples.len() - 1)];
    let mean = samples.iter().sum::<Duration>() / samples.len() as u32;
    println!(
        "LATENCY {label}: n={} p50={:.0}us p95={:.0}us p99={:.0}us mean={:.0}us max={:.0}us",
        samples.len(),
        pct(0.50).as_secs_f64() * 1e6,
        pct(0.95).as_secs_f64() * 1e6,
        pct(0.99).as_secs_f64() * 1e6,
        mean.as_secs_f64() * 1e6,
        samples.last().unwrap().as_secs_f64() * 1e6,
    );
}

/// Sequential requests over one keep-alive client connection.
async fn time_through_proxy(
    proxy: &ProxyGuard,
    headers: Vec<Vec<(String, String)>>,
    expect: StatusCode,
) -> Vec<Duration> {
    let client = client();
    let mut samples = Vec::with_capacity(headers.len());
    for (i, headers) in headers.into_iter().enumerate() {
        let request = request_builder(proxy.addr, "/mcp", None, "application/json", &headers)
            .body(Full::new(Bytes::copy_from_slice(BODY)))
            .unwrap();
        let started = Instant::now();
        let response = client.request(request).await.unwrap();
        let status = response.status();
        response.into_body().collect().await.unwrap();
        let elapsed = started.elapsed();
        assert_eq!(status, expect);
        if i >= WARMUP {
            samples.push(elapsed);
        }
    }
    samples
}

/// Baseline: the same body straight to the mock upstream over one TLS
/// connection (TLS 1.3, X25519MLKEM768), no proxy.
async fn time_direct(upstream: &MockUpstream, count: usize) -> Vec<Duration> {
    let mut roots = rustls::RootCertStore::empty();
    let pem = std::fs::read(&upstream.ca_pem).unwrap();
    for cert in rustls_pemfile::certs(&mut pem.as_slice()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(upstream.addr).await.unwrap();
    tcp.set_nodelay(true).unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(conn);

    let mut samples = Vec::with_capacity(count);
    for i in 0..count + WARMUP {
        let request = hyper::Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("host", "localhost")
            .header("content-type", "application/json")
            .body(Full::new(Bytes::copy_from_slice(BODY)))
            .unwrap();
        let started = Instant::now();
        let response = sender.send_request(request).await.unwrap();
        response.into_body().collect().await.unwrap();
        let elapsed = started.elapsed();
        if i >= WARMUP {
            samples.push(elapsed);
        }
    }
    samples
}

#[ignore = "measurement; run explicitly with --ignored"]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn measure_request_latency() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let total = N + WARMUP;
    let signed = |count: usize| {
        (0..count)
            .map(|_| sign_headers(&keypair, BODY))
            .collect::<Vec<_>>()
    };

    report("direct_to_upstream_tls", time_direct(&upstream, N).await);

    {
        let proxy = start_proxy(dir.path().join("mem").as_path(), &upstream, &[]);
        report(
            "proxy_accept_in_memory_replay",
            time_through_proxy(&proxy, signed(total), StatusCode::OK).await,
        );
    }
    {
        let sub = dir.path().join("wal");
        let wal = sub.join("replay.jsonl");
        let extra = format!(
            "replay_state_path = \"{}\"\n",
            wal.to_string_lossy().replace('\\', "/")
        );
        let proxy = start_proxy_with(&sub, &upstream, &[], &extra);
        report(
            "proxy_accept_fsynced_replay_wal",
            time_through_proxy(&proxy, signed(total), StatusCode::OK).await,
        );
    }
    {
        let proxy = start_proxy(dir.path().join("rej").as_path(), &upstream, &[]);
        let forged: Vec<_> = signed(total)
            .into_iter()
            .map(|headers| {
                headers
                    .into_iter()
                    .map(|(name, value)| {
                        if name.eq_ignore_ascii_case("x-qsentinel-sig") {
                            let mut bytes = hex::decode(&value).unwrap();
                            bytes[100] ^= 1;
                            (name, hex::encode(bytes))
                        } else {
                            (name, value)
                        }
                    })
                    .collect()
            })
            .collect();
        report(
            "proxy_reject_bad_signature_audited",
            time_through_proxy(&proxy, forged, StatusCode::FORBIDDEN).await,
        );
        report(
            "proxy_reject_missing_headers_audited",
            time_through_proxy(&proxy, vec![Vec::new(); total], StatusCode::FORBIDDEN).await,
        );
    }
}
