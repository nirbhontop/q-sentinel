use axum::http::header::{CONTENT_LENGTH, TRANSFER_ENCODING};
use axum::http::{HeaderMap, HeaderName};

pub(super) fn header_block_bytes(headers: &HeaderMap) -> usize {
    headers
        .iter()
        .map(|(name, value)| name.as_str().len() + value.as_bytes().len())
        .sum()
}

/// Structural framing checks that must run before the body is read.
pub(super) fn validate_request_framing(headers: &HeaderMap) -> Result<(), &'static str> {
    let content_lengths = headers.get_all(CONTENT_LENGTH).iter().count();
    if content_lengths > 1 {
        return Err("duplicate_content_length");
    }
    let transfer_encodings = headers.get_all(TRANSFER_ENCODING).iter().count();
    if transfer_encodings > 0 && content_lengths > 0 {
        return Err("content_length_and_transfer_encoding");
    }
    if transfer_encodings > 1 {
        return Err("multiple_transfer_encoding");
    }
    // `connection_nominated` can only strip names it can read. A Connection
    // value that is not visible ASCII is rejected instead of skipped.
    if headers
        .get_all(axum::http::header::CONNECTION)
        .iter()
        .any(|value| value.to_str().is_err())
    {
        return Err("malformed_connection");
    }
    if transfer_encodings == 1 {
        let value = headers
            .get(TRANSFER_ENCODING)
            .and_then(|value| value.to_str().ok())
            .ok_or("malformed_transfer_encoding")?;
        if !value.eq_ignore_ascii_case("chunked") {
            return Err("unsupported_transfer_encoding");
        }
    }
    Ok(())
}

pub(super) fn connection_nominated(headers: &HeaderMap) -> Vec<String> {
    use axum::http::header::CONNECTION;
    let mut names = Vec::new();
    for value in headers.get_all(CONNECTION).iter() {
        let Ok(value) = value.to_str() else {
            continue;
        };
        for token in value.split(',') {
            let token = token.trim().to_ascii_lowercase();
            if !token.is_empty() {
                names.push(token);
            }
        }
    }
    names
}

pub(super) fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    ) || name.as_str().starts_with("proxy-")
}

pub(super) fn is_stripped_header(name: &HeaderName, nominated: &[String]) -> bool {
    is_hop_by_hop(name) || nominated.iter().any(|token| token == name.as_str())
}

pub(super) fn is_streaming_response(headers: &HeaderMap) -> bool {
    use axum::http::header::CONTENT_TYPE;
    let event_stream = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.to_ascii_lowercase().starts_with("text/event-stream"));
    let chunked = headers
        .get(TRANSFER_ENCODING)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"));
    event_stream || chunked
}

pub(super) fn copy_response_headers(out_headers: &mut HeaderMap, upstream_headers: &HeaderMap) {
    use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
    use axum::http::HeaderValue;
    let nominated = connection_nominated(upstream_headers);
    for (name, value) in upstream_headers.iter() {
        if name == CONTENT_LENGTH || is_stripped_header(name, &nominated) {
            continue;
        }
        out_headers.append(name, value.clone());
    }
    if !out_headers.contains_key(CONTENT_TYPE) {
        out_headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header::{CONNECTION, CONTENT_TYPE};
    use axum::http::{HeaderName, HeaderValue};

    #[test]
    fn framing_validator_rejects_smuggling_shapes() {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("5"));
        headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        assert_eq!(
            validate_request_framing(&headers),
            Err("content_length_and_transfer_encoding")
        );

        let mut headers = HeaderMap::new();
        headers.append(CONTENT_LENGTH, HeaderValue::from_static("5"));
        headers.append(CONTENT_LENGTH, HeaderValue::from_static("6"));
        assert_eq!(
            validate_request_framing(&headers),
            Err("duplicate_content_length")
        );

        let mut headers = HeaderMap::new();
        headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("gzip"));
        assert_eq!(
            validate_request_framing(&headers),
            Err("unsupported_transfer_encoding")
        );

        let mut headers = HeaderMap::new();
        headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        assert!(validate_request_framing(&headers).is_ok());

        let mut headers = HeaderMap::new();
        headers.insert(CONNECTION, HeaderValue::from_bytes(b"x-hop\xff").unwrap());
        assert_eq!(
            validate_request_framing(&headers),
            Err("malformed_connection")
        );
    }

    #[test]
    fn connection_nominated_headers_are_stripped() {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONNECTION,
            HeaderValue::from_static("X-Remove-Me, keep-alive"),
        );
        headers.append(
            HeaderName::from_static("x-remove-me"),
            HeaderValue::from_static("1"),
        );
        let nominated = connection_nominated(&headers);
        assert!(nominated.contains(&"x-remove-me".to_string()));
        assert!(is_stripped_header(
            &HeaderName::from_static("x-remove-me"),
            &nominated
        ));
        assert!(!is_stripped_header(
            &HeaderName::from_static("x-keep-me"),
            &nominated
        ));
    }

    #[test]
    fn duplicate_set_cookie_survives_response_copy() {
        let mut upstream = HeaderMap::new();
        upstream.append(
            HeaderName::from_static("set-cookie"),
            HeaderValue::from_static("a=1; Path=/"),
        );
        upstream.append(
            HeaderName::from_static("set-cookie"),
            HeaderValue::from_static("b=2; Path=/"),
        );
        let mut out = HeaderMap::new();
        copy_response_headers(&mut out, &upstream);
        assert_eq!(out.get_all("set-cookie").iter().count(), 2);
    }

    #[test]
    fn nominated_hop_by_hop_response_headers_are_dropped() {
        let mut upstream = HeaderMap::new();
        upstream.insert(CONNECTION, HeaderValue::from_static("x-secret-hop"));
        upstream.append(
            HeaderName::from_static("x-secret-hop"),
            HeaderValue::from_static("drop"),
        );
        upstream.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let mut out = HeaderMap::new();
        copy_response_headers(&mut out, &upstream);
        assert!(out.get("x-secret-hop").is_none());
        assert!(out.get("connection").is_none());
        assert_eq!(out.get(CONTENT_TYPE).unwrap(), "application/json");
    }

    #[test]
    fn streaming_detection_covers_sse_and_chunked() {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream; charset=utf-8"),
        );
        assert!(is_streaming_response(&headers));

        let mut headers = HeaderMap::new();
        headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        assert!(is_streaming_response(&headers));

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        assert!(!is_streaming_response(&headers));
    }
}
