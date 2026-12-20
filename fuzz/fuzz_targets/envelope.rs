//! Envelope v2 canonical message (docs/ENVELOPE-V2.md).
//!
//! Input: 8 bytes of timestamp, then method, path, query, content type and
//! nonce separated by NUL bytes, then the body. Oracles for every accepted
//! input:
//! - the message is the domain tag followed by exactly seven length-prefixed
//!   fields and nothing else;
//! - the timestamp and body-digest fields are the inputs' encodings;
//! - canonicalization is idempotent: signing the decoded canonical fields
//!   yields the same message, so a verifier and a signer cannot disagree.
#![no_main]

use libfuzzer_sys::fuzz_target;
use q_sentinel::crypto::{body_digest, envelope_message, EnvelopeContext};

const DOMAIN: &[u8] = b"q-sentinel-envelope-v2\n";

fn fields(message: &[u8]) -> Vec<&[u8]> {
    assert!(message.starts_with(DOMAIN), "domain tag missing");
    let mut rest = &message[DOMAIN.len()..];
    let mut out = Vec::new();
    while !rest.is_empty() {
        let (len, tail) = rest.split_at(4);
        let len = u32::from_be_bytes(len.try_into().unwrap()) as usize;
        let (field, tail) = tail.split_at(len);
        out.push(field);
        rest = tail;
    }
    out
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 8 {
        return;
    }
    let (timestamp, rest) = data.split_at(8);
    let timestamp = u64::from_le_bytes(timestamp.try_into().unwrap());
    let mut parts = rest.splitn(6, |byte| *byte == 0);
    let mut next = || parts.next().and_then(|part| std::str::from_utf8(part).ok());
    let (Some(method), Some(path), Some(query), Some(content_type), Some(nonce)) =
        (next(), next(), next(), next(), next())
    else {
        return;
    };
    let body = parts.next().unwrap_or_default();

    let context = EnvelopeContext {
        method,
        path,
        query,
        content_type,
        timestamp,
        nonce,
        body,
    };
    let Ok(message) = envelope_message(&context) else {
        return;
    };
    let fields = fields(&message);
    assert_eq!(fields.len(), 7, "field count");
    assert_eq!(fields[4], timestamp.to_string().as_bytes());
    assert_eq!(fields[6], body_digest(body).as_slice());

    let text = |field: &[u8]| std::str::from_utf8(field).unwrap().to_owned();
    let (m, p, q, c, n) = (
        text(fields[0]),
        text(fields[1]),
        text(fields[2]),
        text(fields[3]),
        text(fields[5]),
    );
    let again = envelope_message(&EnvelopeContext {
        method: &m,
        path: &p,
        query: &q,
        content_type: &c,
        timestamp,
        nonce: &n,
        body,
    })
    .expect("canonical fields rejected");
    assert_eq!(again, message, "canonicalization is not idempotent");
});
