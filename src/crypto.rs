//! FIPS 204 envelope authentication and replay protection.
//!
//! Every signed request binds one message:
//!
//! ```text
//! "q-sentinel-envelope-v1\n"
//! || decimal(timestamp) || "\n"
//! || lowercase-hex(nonce) || "\n"
//! || SHA3-256(body)
//! ```
//!
//! `timestamp` and `nonce` are the values from the matching
//! `X-QSentinel-Timestamp` and `X-QSentinel-Nonce` headers. ML-DSA-65 hides
//! nothing in verification (public key and signature are public), so
//! verification is delegated to the audited primitive and revocation side
//! checks use constant-time comparison.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Generate, Keypair, MlDsa65, Signature as MlDsaSignature,
    Signer, SigningKey, Verifier, VerifyingKey,
};
use rand::rngs::OsRng;
use rand::RngCore;
use sha3::{Digest, Sha3_256};
use thiserror::Error;

/// Header carrying the hex-encoded detached ML-DSA-65 signature.
pub const SIG_HEADER: &str = "x-qsentinel-sig";
/// Header carrying the hex-encoded ML-DSA-65 verifying key.
pub const PUBKEY_HEADER: &str = "x-qsentinel-pubkey";
/// Header carrying the decimal Unix timestamp bound into the signature.
pub const TIMESTAMP_HEADER: &str = "x-qsentinel-timestamp";
/// Header carrying the hex-encoded 16-byte nonce bound into the signature.
pub const NONCE_HEADER: &str = "x-qsentinel-nonce";

pub const ML_DSA_65_SEED_LEN: usize = 32;
pub const ML_DSA_65_VERIFYING_KEY_LEN: usize = 1952;
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;
pub const NONCE_LEN: usize = 16;

const DOMAIN: &[u8] = b"q-sentinel-envelope-v1\n";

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
}

/// A generated ML-DSA-65 keypair. The seed is the only secret; the verifying
/// key is stored encoded exactly as it travels in the header.
#[derive(Clone)]
pub struct EnvelopeKeypair {
    seed: [u8; ML_DSA_65_SEED_LEN],
    verifying_key: Vec<u8>,
}

impl EnvelopeKeypair {
    pub fn generate() -> Self {
        let signing_key = SigningKey::<MlDsa65>::generate();
        let exported = signing_key.to_seed();
        let mut seed = [0u8; ML_DSA_65_SEED_LEN];
        seed.copy_from_slice(exported.as_slice());
        Self {
            seed,
            verifying_key: signing_key.verifying_key().encode().to_vec(),
        }
    }

    pub fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        let seed: [u8; ML_DSA_65_SEED_LEN] =
            seed.try_into().map_err(|_| CryptoError::SeedLength)?;
        let signing_key = SigningKey::<MlDsa65>::from_seed((&seed).into());
        Ok(Self {
            seed,
            verifying_key: signing_key.verifying_key().encode().to_vec(),
        })
    }

    pub fn seed_hex(&self) -> String {
        hex::encode(self.seed)
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(&self.verifying_key)
    }

    pub fn public_key(&self) -> &[u8] {
        &self.verifying_key
    }

    pub fn fingerprint_sha3(&self) -> String {
        fingerprint(&self.verifying_key)
    }

    /// Sign one envelope message. The caller supplies the timestamp and nonce
    /// that will travel in the headers.
    pub fn sign(
        &self,
        timestamp: u64,
        nonce_hex: &str,
        body: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let signing_key = SigningKey::<MlDsa65>::from_seed((&self.seed).into());
        let message = envelope_message(timestamp, nonce_hex, body);
        Ok(signing_key.sign(&message).encode().to_vec())
    }

    pub fn verify(
        &self,
        timestamp: u64,
        nonce_hex: &str,
        body: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        verify_signature(&self.verifying_key, timestamp, nonce_hex, body, signature)
    }
}

/// SHA3-256 of the raw public key bytes, hex encoded. This is the identifier
/// used by `revoked_key_sha3` policy entries.
pub fn fingerprint(public_key: &[u8]) -> String {
    hex::encode(Sha3_256::digest(public_key))
}

/// SHA3-256 of a request body, as bound into the signed message.
pub fn body_digest(body: &[u8]) -> [u8; 32] {
    Sha3_256::digest(body).into()
}

/// Canonical signed message for one envelope.
pub fn envelope_message(timestamp: u64, nonce_hex: &str, body: &[u8]) -> Vec<u8> {
    let digest = body_digest(body);
    let mut message = Vec::with_capacity(DOMAIN.len() + 20 + nonce_hex.len() + 32);
    message.extend_from_slice(DOMAIN);
    message.extend_from_slice(timestamp.to_string().as_bytes());
    message.push(b'\n');
    message.extend_from_slice(nonce_hex.as_bytes());
    message.push(b'\n');
    message.extend_from_slice(&digest);
    message
}

/// Verify a detached ML-DSA-65 signature over the canonical envelope message.
pub fn verify_signature(
    public_key: &[u8],
    timestamp: u64,
    nonce_hex: &str,
    body: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    let encoded_key = EncodedVerifyingKey::<MlDsa65>::try_from(public_key)
        .map_err(|_| CryptoError::PublicKeyLength)?;
    let verifying_key = VerifyingKey::<MlDsa65>::decode(&encoded_key);

    let encoded_signature = EncodedSignature::<MlDsa65>::try_from(signature)
        .map_err(|_| CryptoError::SignatureLength)?;
    let signature = MlDsaSignature::<MlDsa65>::decode(&encoded_signature)
        .ok_or(CryptoError::SignatureEncoding)?;

    let message = envelope_message(timestamp, nonce_hex, body);
    verifying_key
        .verify(&message, &signature)
        .map_err(|_| CryptoError::InvalidSignature)
}

/// Generate a fresh 16-byte nonce with the operating system CSPRNG.
pub fn generate_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Current Unix time in seconds.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ReplayError {
    #[error("nonce was already used inside the replay window")]
    DuplicateNonce,
    #[error("nonce cache is full; refusing new requests")]
    CacheExhausted,
    #[error("nonce cache lock is poisoned")]
    Poisoned,
}

/// Thread-safe, bounded nonce cache.
///
/// A nonce is remembered for twice the replay window from the moment it is
/// accepted: a fresh timestamp may be up to `window` seconds in the future, so
/// a signed request using this nonce can remain timestamp-valid for at most
/// `window` more seconds after now.
pub struct ReplayGuard {
    window_secs: u64,
    max_entries: usize,
    seen: Mutex<HashMap<[u8; NONCE_LEN], u64>>,
}

impl ReplayGuard {
    pub fn new(window_secs: u64, max_entries: usize) -> Self {
        Self {
            window_secs: window_secs.max(1),
            max_entries: max_entries.max(1),
            seen: Mutex::new(HashMap::new()),
        }
    }

    pub fn window_secs(&self) -> u64 {
        self.window_secs
    }

    /// Cheapest check first: is the timestamp inside the allowed window?
    pub fn timestamp_is_fresh(&self, timestamp: u64, now: u64) -> bool {
        now.abs_diff(timestamp) <= self.window_secs
    }

    /// Record a nonce after the signature has been verified. Duplicates and
    /// overflow are rejected; pruning keeps the map bounded under load.
    pub fn record_nonce(&self, nonce: [u8; NONCE_LEN], now: u64) -> Result<(), ReplayError> {
        let mut seen = self.seen.lock().map_err(|_| ReplayError::Poisoned)?;
        seen.retain(|_, expires_at| *expires_at > now);

        if seen.contains_key(&nonce) {
            return Err(ReplayError::DuplicateNonce);
        }
        if seen.len() >= self.max_entries {
            return Err(ReplayError::CacheExhausted);
        }
        let expires_at = now.saturating_add(self.window_secs.saturating_mul(2));
        seen.insert(nonce, expires_at);
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.seen.lock().map(|seen| seen.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keypair() -> EnvelopeKeypair {
        EnvelopeKeypair::generate()
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let keypair = keypair();
        let nonce = hex::encode(generate_nonce());
        let signature = keypair
            .sign(1_700_000_000, &nonce, b"{\"jsonrpc\":\"2.0\"}")
            .unwrap();
        assert_eq!(signature.len(), ML_DSA_65_SIGNATURE_LEN);
        keypair
            .verify(1_700_000_000, &nonce, b"{\"jsonrpc\":\"2.0\"}", &signature)
            .unwrap();
    }

    #[test]
    fn tampering_any_bound_field_fails() {
        let keypair = keypair();
        let nonce = hex::encode(generate_nonce());
        let body = br#"{"jsonrpc":"2.0","method":"tools/call"}"#;
        let signature = keypair.sign(1_700_000_000, &nonce, body).unwrap();

        let tampered_body = br#"{"jsonrpc":"2.0","method":"tools/call","params":{}}"#;
        assert!(keypair
            .verify(1_700_000_000, &nonce, tampered_body, &signature)
            .is_err());
        assert!(keypair
            .verify(1_700_000_001, &nonce, body, &signature)
            .is_err());
        assert!(keypair
            .verify(1_700_000_000, "00", body, &signature)
            .is_err());
    }

    #[test]
    fn wrong_key_and_bad_lengths_are_rejected() {
        let signer = keypair();
        let other = keypair();
        let nonce = hex::encode(generate_nonce());
        let signature = signer.sign(100, &nonce, b"x").unwrap();
        assert_eq!(
            other.verify(100, &nonce, b"x", &signature),
            Err(CryptoError::InvalidSignature)
        );
        assert_eq!(
            verify_signature(&[0u8; 10], 100, &nonce, b"x", &signature),
            Err(CryptoError::PublicKeyLength)
        );
        assert_eq!(
            signer.verify(100, &nonce, b"x", &[0u8; 5]),
            Err(CryptoError::SignatureLength)
        );
    }

    #[test]
    fn seed_roundtrip_is_stable() {
        let original = keypair();
        let restored =
            EnvelopeKeypair::from_seed(&hex::decode(original.seed_hex()).unwrap()).unwrap();
        assert_eq!(original.public_key_hex(), restored.public_key_hex());
        assert_eq!(original.fingerprint_sha3(), restored.fingerprint_sha3());
        assert_eq!(original.fingerprint_sha3().len(), 64);
        assert_eq!(original.public_key().len(), ML_DSA_65_VERIFYING_KEY_LEN);
        assert!(EnvelopeKeypair::from_seed(&[1u8; 31]).is_err());
    }

    #[test]
    fn replay_guard_rejects_duplicates_and_stale_timestamps() {
        let guard = ReplayGuard::new(300, 1_000);
        let nonce = generate_nonce();
        assert!(guard.timestamp_is_fresh(1_500, 1_600));
        assert!(!guard.timestamp_is_fresh(1_000, 1_600));

        guard.record_nonce(nonce, 1_600).unwrap();
        assert_eq!(
            guard.record_nonce(nonce, 1_601),
            Err(ReplayError::DuplicateNonce)
        );
        assert_eq!(guard.len(), 1);
    }

    #[test]
    fn replay_guard_prunes_and_stays_bounded() {
        let guard = ReplayGuard::new(10, 2);
        guard.record_nonce([1u8; NONCE_LEN], 100).unwrap();
        guard.record_nonce([2u8; NONCE_LEN], 100).unwrap();
        assert_eq!(
            guard.record_nonce([3u8; NONCE_LEN], 100),
            Err(ReplayError::CacheExhausted)
        );
        // At t = 121 the entries from t = 100 expired (100 + 2*10 < 121).
        guard.record_nonce([3u8; NONCE_LEN], 121).unwrap();
        assert_eq!(guard.len(), 1);
    }

    #[test]
    fn verify_cost_is_measured_not_guessed() {
        let keypair = keypair();
        let nonce = hex::encode(generate_nonce());
        let body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let signature = keypair.sign(1_700_000_000, &nonce, body).unwrap();

        let iterations = 200;
        let started = std::time::Instant::now();
        for _ in 0..iterations {
            keypair
                .verify(1_700_000_000, &nonce, body, &signature)
                .unwrap();
        }
        let per_verify_us = started.elapsed().as_micros() as f64 / iterations as f64;
        println!("ML-DSA-65 verify: {per_verify_us:.1} us/op over {iterations} ops");
        // Generous ceiling: debug builds are much slower than release builds.
        assert!(per_verify_us < 100_000.0);
    }
}
