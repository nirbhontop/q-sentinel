use std::net::SocketAddr;

use axum::body::Bytes;
use axum::http::header::{CONTENT_LENGTH, HOST};
use axum::http::{HeaderValue, Method, Request, Uri};
use http_body_util::{BodyExt as _, Full};
use rustls::pki_types::ServerName;

use super::framing::is_stripped_header;
use crate::policy::is_override_header;
use crate::proxy::ProxyError;

mod pool;
mod stream;
mod tls;

pub(super) use pool::{PooledConn, UpstreamPool};
pub(super) use stream::{collect_capped, streaming_response};
pub use tls::build_client_config;
pub(super) use tls::upstream_connection;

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

pub(super) enum ForwardFailure {
    Downgrade { negotiated: String },
    StreamCapacity,
    Transport(String),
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
