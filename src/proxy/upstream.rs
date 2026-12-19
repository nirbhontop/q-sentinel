use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::http::header::{CONTENT_LENGTH, HOST};
use axum::http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body::Body as HttpBody;
use http_body_util::{BodyExt as _, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, OwnedSemaphorePermit};
use tokio_rustls::TlsConnector;
use tokio_stream::wrappers::ReceiverStream;

use crate::audit::AuditLog;
use crate::policy::Policy;

use super::framing::{copy_response_headers, is_stripped_header};
use super::state::{Metrics, StreamAbort, STREAM_ABORT_REASONS};
use crate::policy::is_override_header;
use crate::proxy::ProxyError;

pub(super) const STREAM_CHANNEL_CAPACITY: usize = 16;
/// The only accepted hybrid group when classical fallback is disabled.
pub const REQUIRED_PQC_GROUP: &str = "X25519MLKEM768";

/// Parsed `https://host[:port][/base-path]` upstream target.
#[derive(Clone)]
pub struct Upstream {
    pub(super) addrs: Vec<SocketAddr>,
    pub(super) tls_name: ServerName<'static>,
    pub(super) base_path: String,
    pub(super) authority: String,
    display: String,
}

impl Upstream {
    pub fn parse(url: &str) -> Result<Self, ProxyError> {
        let rest = url.strip_prefix("https://").ok_or_else(|| {
            ProxyError::InvalidUpstream("upstream must use an https:// URL".into())
        })?;
        if rest.is_empty() {
            return Err(ProxyError::InvalidUpstream("missing host".into()));
        }
        if rest.contains('@') {
            return Err(ProxyError::InvalidUpstream(
                "userinfo is not allowed in the upstream URL".into(),
            ));
        }

        let (authority, path) = match rest.find('/') {
            Some(index) => (&rest[..index], &rest[index..]),
            None => (rest, ""),
        };
        if authority.is_empty() {
            return Err(ProxyError::InvalidUpstream("missing host".into()));
        }

        let (host, port) = split_host_port(authority)?;
        if host.is_empty() {
            return Err(ProxyError::InvalidUpstream("missing host".into()));
        }
        if port == 0 {
            return Err(ProxyError::InvalidUpstream("port 0 is not usable".into()));
        }

        let tls_name = ServerName::try_from(host.clone()).map_err(|_| {
            ProxyError::InvalidUpstream(format!("`{host}` is not a valid TLS server name"))
        })?;
        let base_path = path.trim_end_matches('/').to_string();

        use std::net::ToSocketAddrs;
        let addrs: Vec<SocketAddr> = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|error| {
                ProxyError::InvalidUpstream(format!("could not resolve {host}:{port}: {error}"))
            })?
            .collect();
        if addrs.is_empty() {
            return Err(ProxyError::InvalidUpstream(format!(
                "no addresses resolved for {host}:{port}"
            )));
        }

        Ok(Self {
            addrs,
            tls_name,
            base_path,
            authority: authority.to_string(),
            display: url.to_string(),
        })
    }

    pub(super) fn request_path(&self, uri: &Uri) -> String {
        let path_and_query = uri
            .path_and_query()
            .map(|value| value.as_str())
            .unwrap_or("/");
        format!("{}{}", self.base_path, path_and_query)
    }

    pub fn display(&self) -> &str {
        &self.display
    }

    pub fn authority(&self) -> &str {
        &self.authority
    }
}

fn split_host_port(authority: &str) -> Result<(String, u16), ProxyError> {
    if let Some(inner) = authority.strip_prefix('[') {
        let end = inner
            .find(']')
            .ok_or_else(|| ProxyError::InvalidUpstream("unterminated IPv6 literal".into()))?;
        let host = &inner[..end];
        let remainder = &inner[end + 1..];
        let port = if remainder.is_empty() {
            443
        } else if let Some(port) = remainder.strip_prefix(':') {
            parse_port(port)?
        } else {
            return Err(ProxyError::InvalidUpstream(
                "unexpected characters after IPv6 literal".into(),
            ));
        };
        return Ok((host.to_string(), port));
    }

    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => Ok((host.to_string(), parse_port(port)?)),
        Some(_) => Err(ProxyError::InvalidUpstream(
            "IPv6 literals must be written in brackets".into(),
        )),
        None => Ok((authority.to_string(), 443)),
    }
}

fn parse_port(raw: &str) -> Result<u16, ProxyError> {
    raw.parse::<u16>()
        .map_err(|_| ProxyError::InvalidUpstream(format!("`{raw}` is not a valid port")))
}

pub(super) struct PooledConn {
    pub(super) sender: http1::SendRequest<Full<Bytes>>,
    pub(super) negotiated_group: String,
    pub(super) last_used: Instant,
    pub(super) task: tokio::task::JoinHandle<()>,
}

impl Drop for PooledConn {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Bounded idle pool for one upstream authority + policy digest.
pub(super) struct UpstreamPool {
    key: String,
    max_idle: usize,
    idle_timeout: Duration,
    idle: std::sync::Mutex<std::collections::VecDeque<PooledConn>>,
}

impl UpstreamPool {
    pub(super) fn new(key: String, max_idle: usize, idle_timeout: Duration) -> Self {
        Self {
            key,
            max_idle,
            idle_timeout,
            idle: std::sync::Mutex::new(std::collections::VecDeque::new()),
        }
    }

    pub(super) fn key(&self) -> &str {
        &self.key
    }

    pub(super) fn acquire(&self) -> Option<PooledConn> {
        let mut idle = self.idle.lock().ok()?;
        let now = Instant::now();
        while let Some(conn) = idle.pop_front() {
            let fresh = now.saturating_duration_since(conn.last_used) <= self.idle_timeout;
            if fresh && !conn.sender.is_closed() {
                return Some(conn);
            }
        }
        None
    }

    pub(super) fn release(&self, mut conn: PooledConn) {
        if self.max_idle == 0 || conn.sender.is_closed() {
            return;
        }
        let Ok(mut idle) = self.idle.lock() else {
            return;
        };
        let now = Instant::now();
        while let Some(front) = idle.front() {
            if now.saturating_duration_since(front.last_used) > self.idle_timeout {
                idle.pop_front();
            } else {
                break;
            }
        }
        if idle.len() >= self.max_idle {
            idle.pop_front();
        }
        conn.last_used = now;
        idle.push_back(conn);
    }
}

pub(super) enum ForwardFailure {
    Downgrade { negotiated: String },
    StreamCapacity,
    Transport(String),
}

pub(super) fn group_is_allowed(policy: &Policy, negotiated: &str) -> bool {
    policy.allow_classical_fallback() || negotiated == REQUIRED_PQC_GROUP
}

pub(super) async fn connect_upstream(
    addrs: &[SocketAddr],
    connect_timeout_secs: u64,
) -> Result<TcpStream, ForwardFailure> {
    let timeout = Duration::from_secs(connect_timeout_secs);
    for addr in addrs {
        match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => {
                eprintln!("q-sentinel: upstream connect to {addr} failed: {error}");
            }
            Err(_) => {
                eprintln!("q-sentinel: upstream connect to {addr} timed out");
            }
        }
    }
    Err(ForwardFailure::Transport("connect_failed".to_string()))
}

pub(super) async fn establish(
    upstream: &Upstream,
    tls: &Arc<ClientConfig>,
    policy: &Policy,
) -> Result<PooledConn, ForwardFailure> {
    let tcp = connect_upstream(&upstream.addrs, policy.connect_timeout_secs()).await?;
    let _ = tcp.set_nodelay(true);

    let connector = TlsConnector::from(Arc::clone(tls));
    let tls_stream = connector
        .connect(upstream.tls_name.clone(), tcp)
        .await
        .map_err(|error| {
            eprintln!("q-sentinel: upstream TLS handshake failed: {error}");
            ForwardFailure::Transport("tls_handshake_failed".to_string())
        })?;

    let negotiated = tls_stream
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(|group| format!("{:?}", group.name()))
        .unwrap_or_else(|| "none".to_string());

    if !group_is_allowed(policy, &negotiated) {
        return Err(ForwardFailure::Downgrade { negotiated });
    }

    let io = TokioIo::new(tls_stream);
    let (sender, connection) = http1::handshake::<_, Full<Bytes>>(io)
        .await
        .map_err(|error| {
            eprintln!("q-sentinel: upstream HTTP handshake failed: {error}");
            ForwardFailure::Transport("http_handshake_failed".to_string())
        })?;
    let task = tokio::spawn(async move {
        let _ = connection.await;
    });

    Ok(PooledConn {
        sender,
        negotiated_group: negotiated,
        last_used: Instant::now(),
        task,
    })
}

pub(super) async fn upstream_connection(
    upstream: &Upstream,
    tls: &Arc<ClientConfig>,
    pool: &UpstreamPool,
    policy: &Policy,
) -> Result<(PooledConn, bool), ForwardFailure> {
    if let Some(mut conn) = pool.acquire() {
        if group_is_allowed(policy, &conn.negotiated_group) && conn.sender.ready().await.is_ok() {
            return Ok((conn, true));
        }
    }
    Ok((establish(upstream, tls, policy).await?, false))
}

pub(super) fn build_upstream_request(
    upstream: &Upstream,
    authority: &str,
    parts: &axum::http::request::Parts,
    body: &Bytes,
) -> Result<Request<Full<Bytes>>, ForwardFailure> {
    let target = upstream.request_path(&parts.uri);
    let uri: Uri = target
        .parse()
        .map_err(|_| ForwardFailure::Transport("invalid_upstream_uri".to_string()))?;

    let nominated = super::framing::connection_nominated(&parts.headers);
    let mut builder = Request::builder().method(Method::POST).uri(uri);
    {
        let outbound = builder
            .headers_mut()
            .ok_or_else(|| ForwardFailure::Transport("request_build_failed".to_string()))?;
        for (name, value) in parts.headers.iter() {
            if name == HOST
                || name == CONTENT_LENGTH
                || is_stripped_header(name, &nominated)
                || is_override_header(name.as_str())
            {
                continue;
            }
            outbound.append(name, value.clone());
        }
        outbound.insert(
            HOST,
            HeaderValue::from_str(authority)
                .map_err(|_| ForwardFailure::Transport("invalid_host_header".to_string()))?,
        );
    }

    builder
        .body(Full::new(body.clone()))
        .map_err(|_| ForwardFailure::Transport("request_build_failed".to_string()))
}

/// Record a stream abort. The stream is already terminated by the caller, so
/// a failed audit write cannot let more bytes through; it is reported on
/// stderr and in metrics. The fsyncing write runs under `spawn_blocking`.
pub(super) async fn audit_stream_abort(
    audit: &Arc<AuditLog>,
    metrics: &Metrics,
    reason: StreamAbort,
    detail: &str,
) {
    metrics.inc_stream_abort(reason);
    let event_detail = format!("reason={} {detail}", STREAM_ABORT_REASONS[reason as usize]);
    let audit = Arc::clone(audit);
    let result = tokio::task::spawn_blocking(move || audit.record("stream_aborted", &event_detail))
        .await
        .unwrap_or(Err(crate::audit::AuditError::Poisoned));
    if let Err(error) = result {
        eprintln!("q-sentinel: audit write failed: {error}");
        metrics.inc_audit_failure();
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn streaming_response(
    audit: Arc<AuditLog>,
    metrics: Arc<Metrics>,
    policy: &Policy,
    status: StatusCode,
    headers: HeaderMap,
    upstream_body: hyper::body::Incoming,
    conn: PooledConn,
    permit: OwnedSemaphorePermit,
) -> Response<Body> {
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(STREAM_CHANNEL_CAPACITY);
    let limit = policy.max_stream_bytes();
    let chunk_timeout = Duration::from_secs(policy.stream_chunk_timeout_secs());
    let max_duration = Duration::from_secs(policy.max_stream_duration_secs());

    tokio::spawn(async move {
        let _conn = conn;
        let _permit = permit;
        let mut upstream_body = upstream_body;
        let mut relayed = 0usize;
        let started = Instant::now();

        loop {
            let elapsed = started.elapsed();
            if elapsed >= max_duration {
                audit_stream_abort(
                    &audit,
                    &metrics,
                    StreamAbort::DurationCap,
                    &format!("limit_secs={}", max_duration.as_secs()),
                )
                .await;
                break;
            }
            let remaining = max_duration.saturating_sub(elapsed);
            let capped_by_lifetime = remaining <= chunk_timeout;
            let wait = if capped_by_lifetime {
                remaining
            } else {
                chunk_timeout
            };

            match tokio::time::timeout(wait, upstream_body.frame()).await {
                Err(_) => {
                    if capped_by_lifetime {
                        audit_stream_abort(
                            &audit,
                            &metrics,
                            StreamAbort::DurationCap,
                            &format!("limit_secs={}", max_duration.as_secs()),
                        )
                        .await;
                    } else {
                        audit_stream_abort(
                            &audit,
                            &metrics,
                            StreamAbort::ChunkTimeout,
                            &format!("timeout_secs={}", chunk_timeout.as_secs()),
                        )
                        .await;
                    }
                    break;
                }
                Ok(None) => break,
                Ok(Some(Err(error))) => {
                    audit_stream_abort(
                        &audit,
                        &metrics,
                        StreamAbort::ReadError,
                        &format!("detail={error}"),
                    )
                    .await;
                    break;
                }
                Ok(Some(Ok(frame))) => {
                    let Some(data) = frame.data_ref() else {
                        continue;
                    };
                    relayed = relayed.saturating_add(data.len());
                    if relayed > limit {
                        audit_stream_abort(
                            &audit,
                            &metrics,
                            StreamAbort::ByteCap,
                            &format!("limit={limit}"),
                        )
                        .await;
                        break;
                    }
                    match tokio::time::timeout(chunk_timeout, tx.send(Ok(data.clone()))).await {
                        Err(_) => {
                            audit_stream_abort(
                                &audit,
                                &metrics,
                                StreamAbort::ClientSendTimeout,
                                &format!("timeout_secs={}", chunk_timeout.as_secs()),
                            )
                            .await;
                            break;
                        }
                        Ok(Err(_)) => {
                            audit_stream_abort(
                                &audit,
                                &metrics,
                                StreamAbort::ClientCancelled,
                                "downstream_closed",
                            )
                            .await;
                            break;
                        }
                        Ok(Ok(())) => {}
                    }
                }
            }
        }
    });

    let mut outbound = Response::builder().status(status);
    if let Some(out_headers) = outbound.headers_mut() {
        copy_response_headers(out_headers, &headers);
    }
    outbound
        .body(Body::from_stream(ReceiverStream::new(rx)))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

pub(super) async fn collect_capped(
    max_body_bytes: usize,
    stream_chunk_timeout_secs: u64,
    mut body: hyper::body::Incoming,
) -> Result<Bytes, ForwardFailure> {
    let limit = max_body_bytes;
    let frame_timeout = Duration::from_secs(stream_chunk_timeout_secs);
    if HttpBody::size_hint(&body)
        .upper()
        .is_some_and(|upper| upper > limit as u64)
    {
        return Err(ForwardFailure::Transport("response_too_large".to_string()));
    }

    let mut collected = Vec::new();
    loop {
        match tokio::time::timeout(frame_timeout, body.frame()).await {
            Err(_) => {
                return Err(ForwardFailure::Transport(
                    "response_read_timeout".to_string(),
                ))
            }
            Ok(None) => break,
            Ok(Some(Err(error))) => {
                eprintln!("q-sentinel: upstream response read failed: {error}");
                return Err(ForwardFailure::Transport(
                    "response_read_failed".to_string(),
                ));
            }
            Ok(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    if collected.len().saturating_add(data.len()) > limit {
                        return Err(ForwardFailure::Transport("response_too_large".to_string()));
                    }
                    collected.extend_from_slice(data);
                }
            }
        }
    }
    Ok(Bytes::from(collected))
}

/// Build the upstream TLS client.
pub fn build_client_config(policy: &Policy) -> Result<Arc<ClientConfig>, ProxyError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if let Some(path) = policy.upstream_ca_pem() {
        let pem = std::fs::read(path).map_err(|source| ProxyError::CaRead {
            path: path.to_path_buf(),
            source,
        })?;
        let mut added = 0usize;
        for certificate in rustls_pemfile::certs(&mut std::io::BufReader::new(pem.as_slice())) {
            let certificate = certificate
                .map_err(|error| ProxyError::CaParse(rustls::Error::General(error.to_string())))?;
            roots.add(certificate)?;
            added += 1;
        }
        if added == 0 {
            return Err(ProxyError::EmptyCa(path.to_path_buf()));
        }
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| ProxyError::TlsConfig(error.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_parser_accepts_https_forms() {
        let plain = Upstream::parse("https://127.0.0.1").unwrap();
        assert_eq!(plain.addrs[0].port(), 443);
        assert_eq!(plain.base_path, "");
        assert_eq!(plain.authority, "127.0.0.1");

        let with_port = Upstream::parse("https://127.0.0.1:9443/base/").unwrap();
        assert_eq!(with_port.addrs[0].port(), 9443);
        assert_eq!(with_port.base_path, "/base");
        assert_eq!(with_port.authority, "127.0.0.1:9443");
        assert_eq!(
            with_port.request_path(&"/mcp?x=1".parse().unwrap()),
            "/base/mcp?x=1"
        );

        let ipv6 = Upstream::parse("https://[::1]:8443").unwrap();
        assert_eq!(ipv6.addrs[0].port(), 8443);
    }

    #[test]
    fn upstream_parser_rejects_insecure_or_malformed_urls() {
        assert!(Upstream::parse("http://mcp.example.com").is_err());
        assert!(Upstream::parse("https://").is_err());
        assert!(Upstream::parse("https://host:0").is_err());
        assert!(Upstream::parse("https://user:pass@host").is_err());
        assert!(Upstream::parse("https://host:bad").is_err());
    }
}
