//! Live-socket adversarial tests.
//!
//! Each test starts a real TLS mock upstream (rustls + hyper), generates a real
//! ML-DSA-65 keypair through the `keygen` command, starts the real proxy binary
//! on an ephemeral port, and drives it over TCP with HTTP requests. Nothing is
//! simulated: the TLS handshake, the signature checks, and the audit chain are
//! the production code paths.

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body::Frame;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::service::service_fn;
use hyper::{Request, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_stream::wrappers::ReceiverStream;

use q_sentinel::audit::verify_chain;
use q_sentinel::crypto::EnvelopeKeypair;

const BODY: &[u8] =
    br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ping","arguments":{}}}"#;
const JSON_OK: &[u8] = br#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#;
const BIN: &str = env!("CARGO_BIN_EXE_q-sentinel");

type TestBody = BoxBody<Bytes, std::io::Error>;

/// Response shapes the mock upstream can produce.
#[derive(Clone, Copy)]
enum Mode {
    /// Small static JSON payload, buffered by the proxy.
    Json,
    /// `text/event-stream` with `chunks` data frames separated by `gap_ms`.
    Sse { chunks: usize, gap_ms: u64 },
    /// One SSE frame, then silence forever: exercises the idle timeout.
    Stall,
    /// Endless SSE frames as fast as backpressure allows: exercises the cap.
    Flood { chunk_size: usize },
    /// Serve the first request on a connection, then abort the socket on the
    /// second request without writing a response. Exercises the pool retry.
    CloseOnSecond,
}

fn full_body(bytes: Bytes) -> TestBody {
    Full::new(bytes).map_err(|never| match never {}).boxed()
}

fn sse_body(chunks: Vec<Bytes>, gap: Duration) -> TestBody {
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(8);
    tokio::spawn(async move {
        let last = chunks.len().saturating_sub(1);
        for (index, chunk) in chunks.into_iter().enumerate() {
            if tx.send(Ok(Frame::data(chunk))).await.is_err() {
                return;
            }
            if index < last {
                tokio::time::sleep(gap).await;
            }
        }
    });
    StreamBody::new(ReceiverStream::new(rx)).boxed()
}

fn stall_body(first: Bytes) -> TestBody {
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(4);
    tokio::spawn(async move {
        if tx.send(Ok(Frame::data(first))).await.is_err() {
            return;
        }
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    StreamBody::new(ReceiverStream::new(rx)).boxed()
}

fn flood_body(chunk: Bytes) -> TestBody {
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(8);
    tokio::spawn(async move {
        loop {
            if tx.send(Ok(Frame::data(chunk.clone()))).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    });
    StreamBody::new(ReceiverStream::new(rx)).boxed()
}

/// A body with an unknown size hint: hyper emits it with chunked encoding and
/// no `Content-Length`, which is exactly what the proxy must cap independently.
fn chunked_body(chunks: Vec<Bytes>) -> TestBody {
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(4);
    tokio::spawn(async move {
        for chunk in chunks {
            if tx.send(Ok(Frame::data(chunk))).await.is_err() {
                return;
            }
        }
    });
    StreamBody::new(ReceiverStream::new(rx)).boxed()
}

struct MockUpstream {
    addr: SocketAddr,
    ca_pem: PathBuf,
    bodies: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl MockUpstream {
    fn received(&self) -> Vec<Vec<u8>> {
        self.bodies.lock().unwrap().clone()
    }
}

async fn start_upstream(dir: &Path, pq: bool) -> MockUpstream {
    start_upstream_mode(dir, pq, Mode::Json).await
}

async fn start_upstream_mode(dir: &Path, pq: bool, mode: Mode) -> MockUpstream {
    let (ca_pem_path, server_config) = build_tls(dir, pq);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let task_bodies = Arc::clone(&bodies);

    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let bodies = Arc::clone(&task_bodies);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let io = TokioIo::new(tls);
                // Per-connection request counter so `CloseOnSecond` can serve
                // exactly one request and then abort the socket without a
                // response, simulating a peer closing an idle pooled socket.
                let served = Arc::new(AtomicUsize::new(0));
                let service = service_fn(move |request: Request<hyper::body::Incoming>| {
                    let bodies = Arc::clone(&bodies);
                    let served = Arc::clone(&served);
                    async move {
                        let body = request
                            .into_body()
                            .collect()
                            .await
                            .map(|collected| collected.to_bytes().to_vec())
                            .unwrap_or_default();
                        bodies.lock().unwrap().push(body);

                        let seen = served.fetch_add(1, Ordering::SeqCst);
                        if matches!(mode, Mode::CloseOnSecond) && seen >= 1 {
                            return Err(std::io::Error::other(
                                "mock upstream aborted a reused connection",
                            ));
                        }

                        let (content_type, response_body): (&str, TestBody) = match mode {
                            Mode::Json => {
                                ("application/json", full_body(Bytes::from_static(JSON_OK)))
                            }
                            Mode::Sse { chunks, gap_ms } => (
                                "text/event-stream",
                                sse_body(
                                    (0..chunks)
                                        .map(|index| {
                                            Bytes::from(format!("data: {{\"n\":{index}}}\n\n"))
                                        })
                                        .collect(),
                                    Duration::from_millis(gap_ms),
                                ),
                            ),
                            Mode::Stall => (
                                "text/event-stream",
                                stall_body(Bytes::from_static(b"data: first\n\n")),
                            ),
                            Mode::Flood { chunk_size } => (
                                "text/event-stream",
                                flood_body(Bytes::from(vec![b'x'; chunk_size])),
                            ),
                            Mode::CloseOnSecond => {
                                ("application/json", full_body(Bytes::from_static(JSON_OK)))
                            }
                        };

                        let response = hyper::Response::builder()
                            .status(200)
                            .header("content-type", content_type)
                            .body(response_body)
                            .unwrap();
                        Ok::<_, std::io::Error>(response)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, service)
                    .await;
            });
        }
    });

    MockUpstream {
        addr,
        ca_pem: ca_pem_path,
        bodies,
    }
}

/// Create a private CA and a `localhost` leaf certificate. `pq = false` gives
/// the upstream a server config that can only negotiate the classical X25519
/// group, which is exactly the downgrade the proxy must refuse.
fn build_tls(dir: &Path, pq: bool) -> (PathBuf, rustls::ServerConfig) {
    let mut ca_params = CertificateParams::new(vec!["q-sentinel-test-ca".to_string()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "q-sentinel test CA");
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut leaf_params =
        CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

    let ca_pem_path = dir.join("test-ca.pem");
    std::fs::write(&ca_pem_path, ca_cert.pem()).unwrap();

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if !pq {
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    }

    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf_cert.der().clone(), ca_cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
        .unwrap();

    (ca_pem_path, config)
}

struct ProxyGuard {
    child: Child,
    addr: SocketAddr,
    audit_path: PathBuf,
}

impl Drop for ProxyGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn quoted_list(items: &[String]) -> String {
    items
        .iter()
        .map(|item| format!("\"{item}\""))
        .collect::<Vec<_>>()
        .join(", ")
}

fn policy_toml(ca_pem: &Path, revoked: &[String], extra: &str) -> String {
    let revoked = quoted_list(revoked);
    format!(
        "schema_version = 1\n\
         allow_classical_fallback = false\n\
         require_ml_dsa = true\n\
         replay_window_secs = 300\n\
         revoked_key_sha3 = [{revoked}]\n\
         upstream_ca_pem = \"{}\"\n\
         {extra}",
        ca_pem.to_string_lossy().replace('\\', "/")
    )
}

fn start_proxy(dir: &Path, upstream: &MockUpstream, revoked: &[String]) -> ProxyGuard {
    start_proxy_with(dir, upstream, revoked, "")
}

fn start_proxy_with(
    dir: &Path,
    upstream: &MockUpstream,
    revoked: &[String],
    extra: &str,
) -> ProxyGuard {
    std::fs::create_dir_all(dir).unwrap();
    let policy_path = dir.join("policy.toml");
    std::fs::write(&policy_path, policy_toml(&upstream.ca_pem, revoked, extra)).unwrap();
    let audit_path = dir.join("audit.jsonl");

    let mut child = Command::new(BIN)
        .arg("proxy")
        .arg("--policy")
        .arg(&policy_path)
        .arg("--listen")
        .arg("127.0.0.1:0")
        .arg("--upstream")
        .arg(format!("https://127.0.0.1:{}", upstream.addr.port()))
        .arg("--audit-log")
        .arg(&audit_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn q-sentinel proxy");

    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut addr = None;
    let mut saw_banner = false;

    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line).unwrap();
        if read == 0 {
            let status = child.wait().unwrap();
            panic!("proxy exited before binding: {status:?}");
        }
        if let Some(rest) = line.trim().strip_prefix("q-sentinel listening on http://") {
            addr = Some(rest.parse::<SocketAddr>().unwrap());
        }
        if line.contains("q-sentinel upstream=") {
            saw_banner = true;
        }
        if addr.is_some() && saw_banner {
            break;
        }
    }

    ProxyGuard {
        child,
        addr: addr.unwrap(),
        audit_path,
    }
}

fn run_keygen(dir: &Path) -> EnvelopeKeypair {
    let out_dir = dir.join("keys");
    let status = Command::new(BIN)
        .arg("keygen")
        .arg("--out-dir")
        .arg(&out_dir)
        .status()
        .unwrap();
    assert!(status.success(), "keygen failed");
    let seed_hex = std::fs::read_to_string(out_dir.join("agent.priv")).unwrap();
    let seed = hex::decode(seed_hex.trim()).unwrap();
    let keypair = EnvelopeKeypair::from_seed(&seed).unwrap();
    let public_hex = std::fs::read_to_string(out_dir.join("agent.pub")).unwrap();
    assert_eq!(public_hex.trim(), keypair.public_key_hex());
    keypair
}

fn sign_headers(keypair: &EnvelopeKeypair, body: &[u8]) -> Vec<(String, String)> {
    let nonce = hex::encode(q_sentinel::crypto::generate_nonce());
    sign_headers_with_nonce(keypair, body, &nonce)
}

fn sign_headers_with_nonce(
    keypair: &EnvelopeKeypair,
    body: &[u8],
    nonce: &str,
) -> Vec<(String, String)> {
    let timestamp = q_sentinel::crypto::unix_now();
    let signature = keypair.sign(timestamp, nonce, body).unwrap();
    vec![
        ("X-QSentinel-Sig".to_string(), hex::encode(signature)),
        ("X-QSentinel-PubKey".to_string(), keypair.public_key_hex()),
        ("X-QSentinel-Timestamp".to_string(), timestamp.to_string()),
        ("X-QSentinel-Nonce".to_string(), nonce.to_string()),
    ]
}

fn client() -> Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>> {
    Client::builder(TokioExecutor::new()).build_http()
}

fn request_builder(
    addr: SocketAddr,
    path: &str,
    headers: &[(String, String)],
) -> hyper::http::request::Builder {
    let mut builder = Request::builder()
        .method("POST")
        .uri(format!("http://{addr}{path}"))
        .header("content-type", "application/json");
    for (name, value) in headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    builder
}

async fn post(addr: SocketAddr, headers: &[(String, String)], body: &[u8]) -> (StatusCode, String) {
    let request = request_builder(addr, "/mcp", headers)
        .body(Full::new(Bytes::copy_from_slice(body)))
        .unwrap();
    let response = client().request(request).await.expect("proxy request");
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).to_string())
}

async fn get(addr: SocketAddr, path: &str) -> (StatusCode, String) {
    let request = Request::builder()
        .method("GET")
        .uri(format!("http://{addr}{path}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = client().request(request).await.expect("proxy request");
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).to_string())
}

async fn get_health(addr: SocketAddr) -> (StatusCode, String) {
    get(addr, "/healthz").await
}

async fn get_metrics(addr: SocketAddr) -> String {
    let (status, text) = get(addr, "/metrics").await;
    assert_eq!(status, StatusCode::OK, "metrics endpoint failed");
    text
}

fn metric(text: &str, series: &str) -> u64 {
    let needle = format!("{series} ");
    let value = text
        .lines()
        .find_map(|line| line.strip_prefix(&needle))
        .unwrap_or_else(|| panic!("missing metrics series `{series}` in:\n{text}"));
    value
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("non-numeric value for `{series}`: {value}"))
}

fn audit_events(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter_map(|value| value["event"].as_str().map(str::to_string))
        .collect()
}

fn audit_text(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

async fn wait_until_audited(path: &Path, expected: usize) {
    for _ in 0..200 {
        if audit_events(path).len() >= expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "expected at least {expected} audit events, saw {:?}",
        audit_events(path)
    );
}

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

    let status = Command::new(BIN)
        .arg("audit-check")
        .arg("--log")
        .arg(&proxy.audit_path)
        .status()
        .unwrap();
    assert!(status.success(), "audit-check rejected a valid chain");
}

#[tokio::test]
async fn test_sign_command_emits_verifiable_headers() {
    let dir = tempfile::tempdir().unwrap();
    let keypair = run_keygen(dir.path());
    let body_path = dir.path().join("request.json");
    std::fs::write(&body_path, BODY).unwrap();

    let output = Command::new(BIN)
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
    let timestamp: u64 = headers["x-qsentinel-timestamp"].parse().unwrap();
    let nonce = headers["x-qsentinel-nonce"].clone();
    let signature = hex::decode(&headers["x-qsentinel-sig"]).unwrap();
    let public_key = hex::decode(&headers["x-qsentinel-pubkey"]).unwrap();

    q_sentinel::crypto::verify_signature(&public_key, timestamp, &nonce, BODY, &signature)
        .expect("sign output must verify");
    assert_eq!(headers["x-qsentinel-pubkey"], keypair.public_key_hex());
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
    let request = request_builder(proxy.addr, "/mcp", &headers)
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
    let request = request_builder(proxy.addr, "/mcp", &headers)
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
    let request = request_builder(proxy.addr, "/mcp", &headers)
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

#[tokio::test]
async fn test_stale_pooled_connection_is_retried_once() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream_mode(dir.path(), true, Mode::CloseOnSecond).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

    let headers = sign_headers(&keypair, BODY);
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::OK, "warmup response: {response}");

    // The pooled connection accepted one request, then the mock aborted the
    // second without a response. The proxy must establish a fresh connection
    // and retry once instead of surfacing a transport failure.
    let headers = sign_headers(&keypair, BODY);
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::OK, "retry response: {response}");

    assert_eq!(
        upstream.received().len(),
        3,
        "expected warmup, aborted reuse, and fresh retry"
    );
    let metrics = get_metrics(proxy.addr).await;
    assert!(
        metric(&metrics, "qsentinel_upstream_pool_reused_total") >= 1,
        "retry did not start from a pooled connection:\n{metrics}"
    );
    verify_chain(&proxy.audit_path).unwrap();
}

#[tokio::test]
async fn test_chunked_oversized_body_rejected_413() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy_with(dir.path(), &upstream, &[], "max_body_bytes = 1024\n");

    let headers = sign_headers(&keypair, BODY);
    let mut builder = Request::builder()
        .method("POST")
        .uri(format!("http://{}/mcp", proxy.addr))
        .header("content-type", "application/json");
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

#[tokio::test]
async fn test_nonce_case_canonicalization_and_cache_exhaustion() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy_with(dir.path(), &upstream, &[], "max_replay_entries = 1\n");

    let nonce = hex::encode(q_sentinel::crypto::generate_nonce());
    let headers = sign_headers_with_nonce(&keypair, BODY, &nonce);
    let (status, response) = post(proxy.addr, &headers, BODY).await;
    assert_eq!(status, StatusCode::OK, "first response: {response}");

    // Same nonce, uppercased header. The signed message lowercases the nonce,
    // so verification succeeds and the replay check must still reject it.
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
        "case-mutated replay response: {response}"
    );
    assert!(
        response.contains("nonce_replay"),
        "uppercase nonce bypassed replay: {response}"
    );

    // A fresh nonce cannot fit: the cache holds one record and the cap is one.
    // This is a replay-state failure, not a signature failure.
    let other = hex::encode(q_sentinel::crypto::generate_nonce());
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
    wait_until_audited(&proxy.audit_path, 2).await;
    assert_eq!(
        audit_events(&proxy.audit_path),
        vec!["nonce_replay", "replay_state_error"]
    );
    verify_chain(&proxy.audit_path).unwrap();
}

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

    let mut child = Command::new(BIN)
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
