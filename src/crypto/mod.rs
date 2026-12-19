//! FIPS 204 envelope authentication and replay protection.
//!
//! Envelope format v2 binds the complete canonical request, not just the body:
//!
//! ```text
//! "q-sentinel-envelope-v2\n"
//! || u32_be(len(method))        || method        (uppercase ASCII)
//! || u32_be(len(path))          || path          (exact request path)
//! || u32_be(len(query))         || query         (exact query, no '?')
//! || u32_be(len(content_type))  || content_type  (exact header value)
//! || u32_be(len(timestamp))     || decimal(timestamp)
//! || u32_be(len(nonce))         || lowercase-hex(nonce)
//! || u32_be(32)                 || SHA3-256(body)
//! ```
//!
//! Length prefixes make every field boundary unambiguous. Version 1 (which
//! signed only timestamp, nonce, and body) is rejected: it allowed method,
//! path, query, and content-type substitution after signing. Requests carry
//! `X-QSentinel-Version: 2` so the format is explicit on the wire.
//!
//! ML-DSA-65 hides nothing in verification (public key and signature are
//! public), so verification is delegated to the FIPS 204 implementation and
//! revocation side checks use constant-time comparison.

pub mod envelope;
pub mod keys;
pub mod replay;
pub mod sig;

pub use envelope::envelope_message;
pub use keys::{body_digest, fingerprint};
pub use replay::{ReplayError, ReplayGuard};
pub use sig::{verify_signature, EnvelopeKeypair};

use rand::rngs::OsRng;
use rand::RngCore;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Header carrying the hex-encoded detached ML-DSA-65 signature.
pub const SIG_HEADER: &str = "x-qsentinel-sig";
/// Header carrying the hex-encoded ML-DSA-65 verifying key.
pub const PUBKEY_HEADER: &str = "x-qsentinel-pubkey";
/// Header carrying the decimal Unix timestamp bound into the signature.
pub const TIMESTAMP_HEADER: &str = "x-qsentinel-timestamp";
/// Header carrying the hex-encoded 16-byte nonce bound into the signature.
pub const NONCE_HEADER: &str = "x-qsentinel-nonce";
/// Header carrying the envelope format version. Only `2` is accepted.
pub const VERSION_HEADER: &str = "x-qsentinel-version";

pub const ENVELOPE_VERSION: &str = "2";
pub const ML_DSA_65_SEED_LEN: usize = 32;
pub const ML_DSA_65_VERIFYING_KEY_LEN: usize = 1952;
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;
pub const ML_DSA_65_SIGNATURE_HEX_LEN: usize = ML_DSA_65_SIGNATURE_LEN * 2;
pub const ML_DSA_65_VERIFYING_KEY_HEX_LEN: usize = ML_DSA_65_VERIFYING_KEY_LEN * 2;
pub const NONCE_LEN: usize = 16;
pub const NONCE_HEX_LEN: usize = NONCE_LEN * 2;

/// Bounds applied to every canonical field before allocation.
pub const MAX_METHOD_LEN: usize = 16;
pub const MAX_PATH_LEN: usize = 2048;
pub const MAX_QUERY_LEN: usize = 4096;
pub const MAX_CONTENT_TYPE_LEN: usize = 256;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("ML-DSA-65 seed must be 32 bytes")]
    SeedLength,
    #[error("ML-DSA-65 verifying key must be {ML_DSA_65_VERIFYING_KEY_LEN} bytes")]
    PublicKeyLength,
    #[error("ML-DSA-65 signature must be {ML_DSA_65_SIGNATURE_LEN} bytes")]
    SignatureLength,
    #[error("malformed ML-DSA-65 signature encoding")]
    SignatureEncoding,
    #[error("ML-DSA-65 signature verification failed")]
    InvalidSignature,
    #[error("malformed envelope field: {0}")]
    MalformedField(&'static str),
    #[error("system clock is before the Unix epoch")]
    ClockBeforeEpoch,
}

/// One canonical request. `path` and `query` are the exact components of the
/// request target; `content_type` is the exact single `Content-Type` header
/// value. Signer and verifier MUST populate these from the same representation.
#[derive(Debug, Clone, Copy)]
pub struct EnvelopeContext<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub content_type: &'a str,
    pub timestamp: u64,
    pub nonce: &'a str,
    pub body: &'a [u8],
}

/// Generate a fresh 16-byte nonce with the operating system CSPRNG.
pub fn generate_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Seconds since the Unix epoch for `time`. A time before the epoch is an
/// error, never silently `0`: every timestamp, replay expiry and audit entry
/// depends on it.
pub fn unix_secs(time: SystemTime) -> Result<u64, CryptoError> {
    time.duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| CryptoError::ClockBeforeEpoch)
}

/// Current Unix time in seconds. Fails if the system clock is before 1970.
pub fn unix_now() -> Result<u64, CryptoError> {
    unix_secs(SystemTime::now())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn clock_before_epoch_is_an_error_not_zero() {
        assert_eq!(unix_secs(UNIX_EPOCH), Ok(0));
        assert_eq!(unix_secs(UNIX_EPOCH + Duration::from_secs(5)), Ok(5));
        assert_eq!(
            unix_secs(UNIX_EPOCH - Duration::from_secs(1)),
            Err(CryptoError::ClockBeforeEpoch)
        );
        assert!(unix_now().is_ok());
    }
}
