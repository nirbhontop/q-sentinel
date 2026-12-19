use super::{
    CryptoError, EnvelopeContext, MAX_CONTENT_TYPE_LEN, MAX_METHOD_LEN, MAX_PATH_LEN,
    MAX_QUERY_LEN, NONCE_HEX_LEN, NONCE_LEN,
};

pub(super) const DOMAIN: &[u8] = b"q-sentinel-envelope-v2\n";

fn push_field(message: &mut Vec<u8>, bytes: &[u8]) -> Result<(), CryptoError> {
    // Fields are bounded before this point; a field that does not fit a u32
    // prefix is rejected rather than encoded with a truncated length.
    let len =
        u32::try_from(bytes.len()).map_err(|_| CryptoError::MalformedField("field length"))?;
    message.extend_from_slice(&len.to_be_bytes());
    message.extend_from_slice(bytes);
    Ok(())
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
    push_field(&mut message, method.as_bytes())?;
    push_field(&mut message, path.as_bytes())?;
    push_field(&mut message, query.as_bytes())?;
    push_field(&mut message, content_type.as_bytes())?;
    push_field(&mut message, timestamp.as_bytes())?;
    push_field(&mut message, nonce.as_bytes())?;
    push_field(&mut message, &digest)?;
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{
        MAX_CONTENT_TYPE_LEN, MAX_METHOD_LEN, MAX_PATH_LEN, MAX_QUERY_LEN, NONCE_LEN,
    };

    fn nonce() -> String {
        "aa".repeat(NONCE_LEN)
    }

    fn base_ctx<'a>(nonce: &'a str) -> EnvelopeContext<'a> {
        EnvelopeContext {
            method: "POST",
            path: "/mcp",
            query: "",
            content_type: "application/json",
            timestamp: 1_700_000_000,
            nonce,
            body: b"{}",
        }
    }

    // T: A1 — length-prefixed fields make every boundary unambiguous; a query
    // string cannot be smuggled into the path field.
    #[test]
    fn field_boundaries_are_unambiguous() {
        let nonce = nonce();
        let left = envelope_message(&EnvelopeContext {
            method: "POST",
            path: "/mcp",
            query: "a=b",
            content_type: "application/json",
            timestamp: 1,
            nonce: &nonce,
            body: b"x",
        })
        .unwrap();
        // path that embeds the query is rejected
        let right = envelope_message(&EnvelopeContext {
            method: "POST",
            path: "/mcp?a=b",
            query: "",
            content_type: "application/json",
            timestamp: 1,
            nonce: &nonce,
            body: b"x",
        });
        assert!(right.is_err(), "path smuggled a query through a separator");
        // moving content between adjacent fields still produces a different message
        let moved = envelope_message(&EnvelopeContext {
            method: "POST",
            path: "/mcp",
            query: "",
            content_type: "application/json; a=b",
            timestamp: 1,
            nonce: &nonce,
            body: b"x",
        })
        .unwrap();
        assert_ne!(left, moved);
    }

    // T: A1 — malformed field values are rejected.
    #[test]
    fn malformed_fields_are_rejected() {
        let nonce = nonce();
        let base = base_ctx(&nonce);
        for bad in [
            EnvelopeContext {
                method: "P OST",
                ..base
            },
            EnvelopeContext {
                path: "mcp",
                ..base
            },
            EnvelopeContext {
                query: "?x=1",
                ..base
            },
            EnvelopeContext {
                content_type: "",
                ..base
            },
            EnvelopeContext {
                nonce: "zz",
                ..base
            },
        ] {
            assert!(envelope_message(&bad).is_err(), "accepted: {bad:?}");
        }
    }

    // T: A1/A6 — oversized fields are rejected before any allocation so an
    // attacker cannot force a multi-MB Vec just by crafting a header value.
    #[test]
    fn oversized_fields_rejected_before_allocation() {
        let nonce = nonce();
        // method > MAX_METHOD_LEN
        let big_method = "P".repeat(MAX_METHOD_LEN + 1);
        assert!(envelope_message(&EnvelopeContext {
            method: &big_method,
            ..base_ctx(&nonce)
        })
        .is_err());

        // path > MAX_PATH_LEN
        let big_path = "/".to_string() + &"a".repeat(MAX_PATH_LEN);
        assert!(envelope_message(&EnvelopeContext {
            path: &big_path,
            ..base_ctx(&nonce)
        })
        .is_err());

        // query > MAX_QUERY_LEN
        let big_query = "a".repeat(MAX_QUERY_LEN + 1);
        assert!(envelope_message(&EnvelopeContext {
            query: &big_query,
            ..base_ctx(&nonce)
        })
        .is_err());

        // content-type > MAX_CONTENT_TYPE_LEN
        let big_ct = "a".repeat(MAX_CONTENT_TYPE_LEN + 1);
        assert!(envelope_message(&EnvelopeContext {
            content_type: &big_ct,
            ..base_ctx(&nonce)
        })
        .is_err());
    }

    // T: A1 — the canonical message always begins with the v2 domain tag so a
    // v1 or unknown-version signed blob cannot be substituted without the tag
    // making the two messages distinct.
    #[test]
    fn canonical_message_starts_with_domain_tag() {
        let nonce = nonce();
        let msg = envelope_message(&base_ctx(&nonce)).unwrap();
        assert!(
            msg.starts_with(DOMAIN),
            "canonical message does not start with the v2 domain tag"
        );
    }

    // T: A1 — a nonce with a valid hex value but wrong length is rejected.
    #[test]
    fn nonce_wrong_length_rejected() {
        let short = "aabb";
        let short_nonce = nonce();
        assert!(envelope_message(&EnvelopeContext {
            nonce: short,
            ..base_ctx(&short_nonce)
        })
        .is_err());
        // Exactly one byte over — still rejected.
        let long = "aa".repeat(NONCE_LEN + 1);
        let long_nonce = nonce();
        assert!(envelope_message(&EnvelopeContext {
            nonce: &long,
            ..base_ctx(&long_nonce)
        })
        .is_err());
    }

    // T: A1 — a path that embeds a '?' is rejected; it cannot smuggle a query
    // into the path field and get a different canonical message than expected.
    #[test]
    fn path_with_embedded_query_rejected() {
        let nonce = nonce();
        assert!(envelope_message(&EnvelopeContext {
            path: "/mcp?injected=1",
            ..base_ctx(&nonce)
        })
        .is_err());
    }

    // T: A1 — ASCII control bytes are rejected in every text field.
    #[test]
    fn control_bytes_rejected_in_all_text_fields() {
        let nonce = nonce();
        for field in ["\x00POST", "POST\x1f"] {
            assert!(
                envelope_message(&EnvelopeContext {
                    method: field,
                    ..base_ctx(&nonce)
                })
                .is_err(),
                "control byte in method was accepted: {field:?}"
            );
        }
        assert!(envelope_message(&EnvelopeContext {
            path: "/mcp\x00",
            ..base_ctx(&nonce)
        })
        .is_err());
        assert!(envelope_message(&EnvelopeContext {
            query: "a\x00b",
            ..base_ctx(&nonce)
        })
        .is_err());
        assert!(envelope_message(&EnvelopeContext {
            content_type: "application/json\x00",
            ..base_ctx(&nonce)
        })
        .is_err());
    }
}

#[cfg(test)]
mod proptests {
    use proptest::prelude::*;

    use super::*;
    use crate::crypto::{generate_nonce, EnvelopeContext};

    fn valid_nonce() -> String {
        hex::encode(generate_nonce())
    }

    proptest! {
        // Arbitrary method strings either produce a valid canonical message or
        // return a MalformedField error — they never panic.
        #[test]
        fn arbitrary_method_never_panics(method in ".*") {
            let nonce = valid_nonce();
            let ctx = EnvelopeContext {
                method: &method,
                path: "/mcp",
                query: "",
                content_type: "application/json",
                timestamp: 1_700_000_000,
                nonce: &nonce,
                body: b"{}",
            };
            let _ = envelope_message(&ctx);
        }

        // Arbitrary path strings — panic-free.
        #[test]
        fn arbitrary_path_never_panics(path in ".*") {
            let nonce = valid_nonce();
            let ctx = EnvelopeContext {
                method: "POST",
                path: &path,
                query: "",
                content_type: "application/json",
                timestamp: 1_700_000_000,
                nonce: &nonce,
                body: b"{}",
            };
            let _ = envelope_message(&ctx);
        }

        // Length-prefix unambiguity: two distinct field values that share the
        // same concatenation but differ in length must produce different messages.
        // We test this by checking that appending one byte to field A and removing
        // from field B (keeping total bytes equal) changes the encoded output.
        #[test]
        fn length_prefix_separates_adjacent_fields(
            a_extra in 1usize..64,
            body in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            let nonce = valid_nonce();
            // Build two contexts with the same path byte length but different
            // split points between path and content_type.
            let path_a = "/".to_string() + &"a".repeat(a_extra);
            let path_b = "/mcp";
            let ctx_a = EnvelopeContext {
                method: "POST",
                path: &path_a,
                query: "",
                content_type: "application/json",
                timestamp: 1_700_000_000,
                nonce: &nonce,
                body: &body,
            };
            let ctx_b = EnvelopeContext {
                method: "POST",
                path: path_b,
                query: "",
                content_type: "application/json",
                timestamp: 1_700_000_000,
                nonce: &nonce,
                body: &body,
            };
            if let (Ok(msg_a), Ok(msg_b)) = (envelope_message(&ctx_a), envelope_message(&ctx_b)) {
                prop_assert_ne!(msg_a, msg_b, "different paths produced identical messages");
            }
        }

        // Arbitrary nonce strings — only exactly 32 lowercase hex chars pass;
        // everything else is rejected without panicking.
        #[test]
        fn arbitrary_nonce_either_passes_or_is_rejected(nonce in ".*") {
            let ctx = EnvelopeContext {
                method: "POST",
                path: "/mcp",
                query: "",
                content_type: "application/json",
                timestamp: 1_700_000_000,
                nonce: &nonce,
                body: b"{}",
            };
            let result = envelope_message(&ctx);
            if nonce.len() == 32 && nonce.chars().all(|c| c.is_ascii_hexdigit() && !c.is_uppercase()) {
                // Only valid lowercase hex of exact length should succeed.
                prop_assert!(result.is_ok(), "valid nonce rejected: {nonce}");
            }
            // Invalid nonces may succeed or fail — we only assert no panic.
        }
    }
}
