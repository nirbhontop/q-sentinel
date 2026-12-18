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
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_stream::wrappers::ReceiverStream;

use q_sentinel::audit::verify_chain;
use q_sentinel::crypto::{self, EnvelopeContext, EnvelopeKeypair};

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
    /// JSON with two `Set-Cookie` headers that must both survive.
    SetCookies,
    /// `text/event-stream` with `chunks` data frames separated by `gap_ms`.
    Sse { chunks: usize, gap_ms: u64 },
    /// One SSE frame, then silence forever: exercises the idle/lifetime limits.
    Stall,
    /// Endless SSE frames as fast as backpressure allows: exercises the cap.
    Flood { chunk_size: usize },
    /// Serve the first request on a connection, then abort the socket on the
    /// second request without writing a response. Exercises ambiguous send.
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
                // response, simulating a peer closing a reused socket after
                // the request may already have been processed.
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
                            Mode::Json | Mode::SetCookies | Mode::CloseOnSecond => {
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
                        };

                        let mut builder = hyper::Response::builder()
                            .status(200)
                            .header("content-type", content_type);
                        if matches!(mode, Mode::SetCookies) {
                            builder = builder
                                .header("set-cookie", "first=1; Path=/; HttpOnly")
                                .header("set-cookie", "second=2; Path=/; HttpOnly");
                        }
                        let response = builder.body(response_body).unwrap();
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
    start_proxy_with_ca(dir, upstream, revoked, extra, &upstream.ca_pem)
}

fn start_proxy_with_ca(
    dir: &Path,
    upstream: &MockUpstream,
    revoked: &[String],
    extra: &str,
    ca_pem: &Path,
) -> ProxyGuard {
    std::fs::create_dir_all(dir).unwrap();
    let policy_path = dir.join("policy.toml");
    std::fs::write(&policy_path, policy_toml(ca_pem, revoked, extra)).unwrap();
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

fn sign_request(
    keypair: &EnvelopeKeypair,
    method: &str,
    path: &str,
    query: &str,
    content_type: &str,
    timestamp: u64,
    body: &[u8],
) -> Vec<(String, String)> {
    let nonce = hex::encode(crypto::generate_nonce());
    sign_request_with_nonce(
        keypair,
        method,
        path,
        query,
        content_type,
        timestamp,
        &nonce,
        body,
    )
}

#[allow(clippy::too_many_arguments)]
fn sign_request_with_nonce(
    keypair: &EnvelopeKeypair,
    method: &str,
    path: &str,
    query: &str,
    content_type: &str,
    timestamp: u64,
    nonce: &str,
    body: &[u8],
) -> Vec<(String, String)> {
    let context = EnvelopeContext {
        method,
        path,
        query,
        content_type,
        timestamp,
        nonce,
        body,
    };
    let signature = keypair.sign(&context).unwrap();
    vec![
        (
            "X-QSentinel-Version".to_string(),
            crypto::ENVELOPE_VERSION.to_string(),
        ),
        ("X-QSentinel-Sig".to_string(), hex::encode(signature)),
        ("X-QSentinel-PubKey".to_string(), keypair.public_key_hex()),
        ("X-QSentinel-Timestamp".to_string(), timestamp.to_string()),
        ("X-QSentinel-Nonce".to_string(), nonce.to_string()),
    ]
}

fn sign_headers(keypair: &EnvelopeKeypair, body: &[u8]) -> Vec<(String, String)> {
    sign_request(
        keypair,
        "POST",
        "/mcp",
        "",
        "application/json",
        crypto::unix_now(),
        body,
    )
}

fn sign_headers_with_nonce(
    keypair: &EnvelopeKeypair,
    body: &[u8],
    nonce: &str,
) -> Vec<(String, String)> {
    sign_request_with_nonce(
        keypair,
        "POST",
        "/mcp",
        "",
        "application/json",
        crypto::unix_now(),
        nonce,
        body,
    )
}

fn client() -> Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>> {
    Client::builder(TokioExecutor::new()).build_http()
}

fn request_builder(
    addr: SocketAddr,
    path: &str,
    query: Option<&str>,
    content_type: &str,
    headers: &[(String, String)],
) -> hyper::http::request::Builder {
    let uri = match query {
        Some(query) => format!("http://{addr}{path}?{query}"),
        None => format!("http://{addr}{path}"),
    };
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", content_type);
    for (name, value) in headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    builder
}

async fn post(addr: SocketAddr, headers: &[(String, String)], body: &[u8]) -> (StatusCode, String) {
    post_custom(addr, "/mcp", None, "application/json", headers, body).await
}

async fn post_custom(
    addr: SocketAddr,
    path: &str,
    query: Option<&str>,
    content_type: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> (StatusCode, String) {
    let request = request_builder(addr, path, query, content_type, headers)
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

async fn wait_for_audit_detail(path: &Path, needle: &str) {
    for _ in 0..300 {
        if audit_text(path).contains(needle) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "audit log never contained `{needle}`:\n{}",
        audit_text(path)
    );
}

/// Write a raw HTTP/1.1 request and read the full response. `Connection: close`
/// makes the server close the socket so `read_to_end` terminates.
async fn raw_request(addr: SocketAddr, request: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    String::from_utf8_lossy(&response).into_owned()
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
        crypto::unix_now(),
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
        crypto::unix_now(),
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
        crypto::unix_now(),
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
        crypto::unix_now(),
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
        crypto::unix_now(),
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
        crypto::unix_now(),
        BODY,
    );
    let (status, response) =
        post_custom(proxy.addr, "/rpc", None, "application/json", &headers, BODY).await;
    assert_eq!(status, StatusCode::OK, "response: {response}");
    assert_eq!(upstream.received().len(), 1);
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

    let stale = crypto::unix_now().saturating_sub(1_000);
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
        response.starts_with("HTTP/1.1 4"),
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
async fn test_remote_listen_requires_explicit_flag() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let policy_path = dir.path().join("policy.toml");
    std::fs::write(&policy_path, policy_toml(&upstream.ca_pem, &[], "")).unwrap();

    let mut child = Command::new(BIN)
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

    let output = Command::new(BIN)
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

    let ok = Command::new(BIN)
        .arg("audit-check")
        .arg("--log")
        .arg(&proxy.audit_path)
        .arg("--expect-hash")
        .arg(&anchor)
        .output()
        .unwrap();
    assert!(ok.status.success(), "valid anchor was rejected");

    let bad = Command::new(BIN)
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

// ---------------------------------------------------------------------------
// Phase 3 adversarial gap tests
// ---------------------------------------------------------------------------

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

    let mut child = Command::new(BIN)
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
