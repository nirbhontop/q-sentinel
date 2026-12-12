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
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper::{Request, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use q_sentinel::audit::verify_chain;
use q_sentinel::crypto::EnvelopeKeypair;

const BODY: &[u8] =
    br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ping","arguments":{}}}"#;
const BIN: &str = env!("CARGO_BIN_EXE_q-sentinel");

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
                let service = service_fn(move |request: Request<hyper::body::Incoming>| {
                    let bodies = Arc::clone(&bodies);
                    async move {
                        let body = request
                            .into_body()
                            .collect()
                            .await
                            .map(|collected| collected.to_bytes().to_vec())
                            .unwrap_or_default();
                        bodies.lock().unwrap().push(body);
                        let response = hyper::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from_static(
                                br#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#,
                            )))
                            .unwrap();
                        Ok::<_, std::convert::Infallible>(response)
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

fn policy_toml(ca_pem: &Path, revoked: &[String]) -> String {
    let revoked = revoked
        .iter()
        .map(|fingerprint| format!("\"{fingerprint}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "schema_version = 1\n\
         allow_classical_fallback = false\n\
         require_ml_dsa = true\n\
         replay_window_secs = 300\n\
         revoked_key_sha3 = [{revoked}]\n\
         upstream_ca_pem = \"{}\"\n",
        ca_pem.to_string_lossy().replace('\\', "/")
    )
}

fn start_proxy(dir: &Path, upstream: &MockUpstream, revoked: &[String]) -> ProxyGuard {
    let policy_path = dir.join("policy.toml");
    std::fs::write(&policy_path, policy_toml(&upstream.ca_pem, revoked)).unwrap();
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
    let timestamp = q_sentinel::crypto::unix_now();
    let nonce = hex::encode(q_sentinel::crypto::generate_nonce());
    let signature = keypair.sign(timestamp, &nonce, body).unwrap();
    vec![
        ("X-QSentinel-Sig".to_string(), hex::encode(signature)),
        ("X-QSentinel-PubKey".to_string(), keypair.public_key_hex()),
        ("X-QSentinel-Timestamp".to_string(), timestamp.to_string()),
        ("X-QSentinel-Nonce".to_string(), nonce),
    ]
}

fn client() -> Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>> {
    Client::builder(TokioExecutor::new()).build_http()
}

async fn post(addr: SocketAddr, headers: &[(String, String)], body: &[u8]) -> (StatusCode, String) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(format!("http://{addr}/mcp"))
        .header("content-type", "application/json");
    for (name, value) in headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    let request = builder
        .body(Full::new(Bytes::copy_from_slice(body)))
        .unwrap();
    let response = client().request(request).await.expect("proxy request");
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).to_string())
}

async fn get_health(addr: SocketAddr) -> (StatusCode, String) {
    let request = Request::builder()
        .method("GET")
        .uri(format!("http://{addr}/healthz"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = client().request(request).await.expect("health request");
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).to_string())
}

fn audit_events(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter_map(|value| value["event"].as_str().map(str::to_string))
        .collect()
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
async fn test_measures_proxy_overhead() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path(), true).await;
    let keypair = run_keygen(dir.path());
    let proxy = start_proxy(dir.path(), &upstream, &[]);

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

    micros.sort_unstable();
    let median = micros[samples / 2];
    let p95 = micros[(samples * 95 / 100).min(samples - 1)];
    let max = *micros.last().unwrap();
    println!(
        "proxy round trip (signed request, fresh TLS upstream conn): median={median} us p95={p95} us max={max} us over {samples} requests"
    );
    assert!(
        median < 500_000,
        "median latency unexpectedly high: {median} us"
    );
}
