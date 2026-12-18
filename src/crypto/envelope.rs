use super::{
    CryptoError, EnvelopeContext, MAX_CONTENT_TYPE_LEN, MAX_METHOD_LEN, MAX_PATH_LEN,
    MAX_QUERY_LEN, NONCE_HEX_LEN, NONCE_LEN,
};

pub(super) const DOMAIN: &[u8] = b"q-sentinel-envelope-v2\n";

fn push_field(message: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    message.extend_from_slice(&len.to_be_bytes());
    message.extend_from_slice(bytes);
}

fn canonical_method(method: &str) -> Result<String, CryptoError> {
    if method.is_empty() || method.len() > MAX_METHOD_LEN {
        return Err(CryptoError::MalformedField("method length"));
    }
    let upper = method.to_ascii_uppercase();
    if !upper.bytes().all(|byte| byte.is_ascii_uppercase()) {
        return Err(CryptoError::MalformedField("method characters"));
    }
    Ok(upper)
}

fn canonical_path(path: &str) -> Result<&str, CryptoError> {
    if !path.starts_with('/') || path.len() > MAX_PATH_LEN {
        return Err(CryptoError::MalformedField("path"));
    }
    if path.contains(['?', '#']) || path.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(CryptoError::MalformedField("path characters"));
    }
    Ok(path)
}

fn canonical_query(query: &str) -> Result<&str, CryptoError> {
    if query.len() > MAX_QUERY_LEN || query.starts_with('?') || query.contains('#') {
        return Err(CryptoError::MalformedField("query"));
    }
    if query.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(CryptoError::MalformedField("query characters"));
    }
    Ok(query)
}

fn canonical_content_type(content_type: &str) -> Result<&str, CryptoError> {
    if content_type.is_empty() || content_type.len() > MAX_CONTENT_TYPE_LEN {
        return Err(CryptoError::MalformedField("content-type length"));
    }
    if content_type
        .bytes()
        .any(|byte| byte.is_ascii_control() || !byte.is_ascii())
    {
        return Err(CryptoError::MalformedField("content-type characters"));
    }
    Ok(content_type)
}

fn canonical_nonce(nonce_hex: &str) -> Result<String, CryptoError> {
    if nonce_hex.len() != NONCE_HEX_LEN {
        return Err(CryptoError::MalformedField("nonce length"));
    }
    let bytes = hex::decode(nonce_hex).map_err(|_| CryptoError::MalformedField("nonce hex"))?;
    if bytes.len() != NONCE_LEN {
        return Err(CryptoError::MalformedField("nonce length"));
    }
    Ok(hex::encode(bytes))
}

/// Build the canonical signed message for envelope v2.
pub fn envelope_message(context: &EnvelopeContext<'_>) -> Result<Vec<u8>, CryptoError> {
    let method = canonical_method(context.method)?;
    let path = canonical_path(context.path)?;
    let query = canonical_query(context.query)?;
    let content_type = canonical_content_type(context.content_type)?;
    let nonce = canonical_nonce(context.nonce)?;
    let timestamp = context.timestamp.to_string();
    let digest = super::keys::body_digest(context.body);

    let mut message = Vec::with_capacity(
        DOMAIN.len()
            + 7 * 4
            + method.len()
            + path.len()
            + query.len()
            + content_type.len()
            + timestamp.len()
            + nonce.len()
            + digest.len(),
    );
    message.extend_from_slice(DOMAIN);
    push_field(&mut message, method.as_bytes());
    push_field(&mut message, path.as_bytes());
    push_field(&mut message, query.as_bytes());
    push_field(&mut message, content_type.as_bytes());
    push_field(&mut message, timestamp.as_bytes());
    push_field(&mut message, nonce.as_bytes());
    push_field(&mut message, &digest);
    Ok(message)
}
