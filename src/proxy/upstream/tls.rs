use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use http_body_util::Full;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::policy::Policy;

use crate::proxy::ProxyError;

use super::*;

pub(in crate::proxy) fn group_is_allowed(policy: &Policy, negotiated: &str) -> bool {
    policy.allow_classical_fallback() || negotiated == REQUIRED_PQC_GROUP
}
pub(in crate::proxy) async fn connect_upstream(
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
pub(in crate::proxy) async fn establish(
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
pub(in crate::proxy) async fn upstream_connection(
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
