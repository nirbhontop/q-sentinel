#![allow(dead_code)]

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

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

pub use q_sentinel::audit::verify_chain;
pub use q_sentinel::crypto::{self, EnvelopeContext, EnvelopeKeypair};

pub const BODY: &[u8] =
    br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ping","arguments":{}}}"#;
pub const JSON_OK: &[u8] = br#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#;
pub const BIN: &str = env!("CARGO_BIN_EXE_q-sentinel");

pub type TestBody = BoxBody<Bytes, std::io::Error>;

/// Response shapes the mock upstream can produce.
#[derive(Clone, Copy)]
pub enum Mode {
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
    /// Delay the entire response (including headers) by `delay_ms` milliseconds.
    /// Keeps the request-concurrency permit held until the response is sent.
    SlowJson { delay_ms: u64 },
}

pub fn full_body(bytes: Bytes) -> TestBody {
    Full::new(bytes).map_err(|never| match never {}).boxed()
}

pub fn sse_body(chunks: Vec<Bytes>, gap: Duration) -> TestBody {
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

pub fn stall_body(first: Bytes) -> TestBody {
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(4);
    tokio::spawn(async move {
        if tx.send(Ok(Frame::data(first))).await.is_err() {
            return;
        }
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    StreamBody::new(ReceiverStream::new(rx)).boxed()
}

pub fn flood_body(chunk: Bytes) -> TestBody {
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
pub fn chunked_body(chunks: Vec<Bytes>) -> TestBody {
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

pub struct MockUpstream {
    pub addr: SocketAddr,
    pub ca_pem: PathBuf,
    pub bodies: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl MockUpstream {
    pub fn received(&self) -> Vec<Vec<u8>> {
        self.bodies.lock().unwrap().clone()
    }
}

pub async fn start_upstream(dir: &Path, pq: bool) -> MockUpstream {
    start_upstream_mode(dir, pq, Mode::Json).await
}

pub async fn start_upstream_mode(dir: &Path, pq: bool, mode: Mode) -> MockUpstream {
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

                        if let Mode::SlowJson { delay_ms } = mode {
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }
                        let (content_type, response_body): (&str, TestBody) = match mode {
                            Mode::Json
                            | Mode::SetCookies
                            | Mode::CloseOnSecond
                            | Mode::SlowJson { .. } => {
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
pub fn build_tls(dir: &Path, pq: bool) -> (PathBuf, rustls::ServerConfig) {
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

pub struct ProxyGuard {
    pub child: Child,
    pub addr: SocketAddr,
    pub audit_path: PathBuf,
}

impl Drop for ProxyGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn quoted_list(items: &[String]) -> String {
    items
        .iter()
        .map(|item| format!("\"{item}\""))
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn policy_toml(ca_pem: &Path, revoked: &[String], extra: &str) -> String {
    let revoked = quoted_list(revoked);
    // `extra` may set its own replay window; TOML rejects duplicate keys.
    let window = if extra.contains("replay_window_secs") {
        ""
    } else {
        "replay_window_secs = 300\n"
    };
    let fallback = if extra.contains("allow_classical_fallback") {
        ""
    } else {
        "allow_classical_fallback = false\n"
    };
    // Secure mode is the default. Most tests exercise one mechanism and use
    // development mode, written explicitly; secure-mode tests set their own.
    let ml_dsa = if extra.contains("require_ml_dsa") {
        ""
    } else {
        "require_ml_dsa = true\n"
    };
    let mode = if extra.contains("deployment_mode") {
        ""
    } else {
        "deployment_mode = \"development\"\n"
    };
    format!(
        "schema_version = 1\n\
         {mode}\
         {fallback}\
         {ml_dsa}\
         {window}\
         revoked_key_sha3 = [{revoked}]\n\
         upstream_ca_pem = \"{}\"\n\
         {extra}",
        ca_pem.to_string_lossy().replace('\\', "/")
    )
}

pub fn start_proxy(dir: &Path, upstream: &MockUpstream, revoked: &[String]) -> ProxyGuard {
    start_proxy_with(dir, upstream, revoked, "")
}

pub fn start_proxy_with(
    dir: &Path,
    upstream: &MockUpstream,
    revoked: &[String],
    extra: &str,
) -> ProxyGuard {
    start_proxy_with_ca(dir, upstream, revoked, extra, &upstream.ca_pem)
}

pub fn start_proxy_with_ca(
    dir: &Path,
    upstream: &MockUpstream,
    revoked: &[String],
    extra: &str,
    ca_pem: &Path,
) -> ProxyGuard {
    start_proxy_full(dir, upstream, revoked, extra, ca_pem, "127.0.0.1:0", &[])
}

/// Like `start_proxy_with_ca`, with an explicit `--listen` address and extra
/// CLI arguments (for example `--allow-remote-listen`).
pub fn start_proxy_full(
    dir: &Path,
    upstream: &MockUpstream,
    revoked: &[String],
    extra: &str,
    ca_pem: &Path,
    listen: &str,
    extra_args: &[&str],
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
        .arg(listen)
        .args(extra_args)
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

pub fn run_keygen(dir: &Path) -> EnvelopeKeypair {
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

pub fn sign_request(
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
pub fn sign_request_with_nonce(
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

pub fn sign_headers(keypair: &EnvelopeKeypair, body: &[u8]) -> Vec<(String, String)> {
    sign_request(
        keypair,
        "POST",
        "/mcp",
        "",
        "application/json",
        crypto::unix_now().unwrap(),
        body,
    )
}

pub fn sign_headers_with_nonce(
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
        crypto::unix_now().unwrap(),
        nonce,
        body,
    )
}

pub fn client() -> Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>> {
    Client::builder(TokioExecutor::new()).build_http()
}

pub fn request_builder(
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

pub async fn post(
    addr: SocketAddr,
    headers: &[(String, String)],
    body: &[u8],
) -> (StatusCode, String) {
    post_custom(addr, "/mcp", None, "application/json", headers, body).await
}

pub async fn post_custom(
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

pub async fn get(addr: SocketAddr, path: &str) -> (StatusCode, String) {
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

pub async fn get_health(addr: SocketAddr) -> (StatusCode, String) {
    get(addr, "/healthz").await
}

pub async fn get_metrics(addr: SocketAddr) -> String {
    let (status, text) = get(addr, "/metrics").await;
    assert_eq!(status, StatusCode::OK, "metrics endpoint failed");
    text
}

pub fn metric(text: &str, series: &str) -> u64 {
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

pub fn audit_events(path: &std::path::Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter_map(|value| value["event"].as_str().map(str::to_string))
        .collect()
}

pub fn audit_text(path: &std::path::Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

pub async fn wait_until_audited(path: &std::path::Path, expected: usize) {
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

pub async fn wait_for_audit_detail(path: &std::path::Path, needle: &str) {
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
pub async fn raw_request(addr: SocketAddr, request: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

/// Start the proxy on `dir/policy.toml` (already written) and assert it exits
/// non-zero before binding, with `needle` in stderr.
pub fn expect_startup_refused(dir: &Path, upstream: &MockUpstream, needle: &str) {
    let mut child = Command::new(BIN)
        .arg("proxy")
        .arg("--policy")
        .arg(dir.join("policy.toml"))
        .arg("--listen")
        .arg("127.0.0.1:0")
        .arg("--upstream")
        .arg(format!("https://127.0.0.1:{}", upstream.addr.port()))
        .arg("--audit-log")
        .arg(dir.join("audit.jsonl"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn q-sentinel");
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            let stderr = child
                .stderr
                .take()
                .map(std::io::read_to_string)
                .and_then(Result::ok)
                .unwrap_or_default();
            assert!(!status.success(), "proxy started; stderr: {stderr}");
            assert!(stderr.contains(needle), "unexpected stderr: {stderr}");
            return;
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("proxy did not refuse to start");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}
