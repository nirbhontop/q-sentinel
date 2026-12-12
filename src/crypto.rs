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
use std::io::{BufRead, Write};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Generate, Keypair, MlDsa65, Signature as MlDsaSignature,
    Signer, SigningKey, Verifier, VerifyingKey,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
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

/// Canonical signed message for one envelope. The nonce is lowercased first so
/// `X-QSentinel-Nonce` casing can never split one nonce into two signed forms.
pub fn envelope_message(timestamp: u64, nonce_hex: &str, body: &[u8]) -> Vec<u8> {
    let digest = body_digest(body);
    let nonce_hex = nonce_hex.to_ascii_lowercase();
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
    #[error("replay state error: {0}")]
    Persistence(String),
}

impl From<std::io::Error> for ReplayError {
    fn from(error: std::io::Error) -> Self {
        Self::Persistence(error.to_string())
    }
}

#[derive(Serialize, Deserialize)]
struct PersistedNonce {
    nonce: String,
    expires_at_unix: u64,
}

/// How many accepted nonces may pass between background expiry sweeps.
const PRUNE_INTERVAL: usize = 256;

struct Wal {
    path: std::path::PathBuf,
    file: std::fs::File,
    lines: usize,
}

struct ReplayState {
    seen: HashMap<[u8; NONCE_LEN], u64>,
    wal: Option<Wal>,
    since_prune: usize,
}

/// Thread-safe, bounded nonce cache with an optional crash-safe WAL.
///
/// A nonce is remembered for twice the replay window from the moment it is
/// accepted: a fresh timestamp may be up to `window` seconds in the future, so
/// a signed request using this nonce can remain timestamp-valid for at most
/// `window` more seconds after now.
///
/// The in-memory map never exceeds `max_entries`; a flood is rejected with
/// `CacheExhausted` instead of silently evicting live replay evidence. When a
/// state path is configured, every accepted nonce is appended to a JSONL WAL
/// and flushed, the WAL is compacted atomically on startup and whenever it
/// grows past twice the capacity, and expired records are pruned at load.
pub struct ReplayGuard {
    window_secs: u64,
    max_entries: usize,
    state: Mutex<ReplayState>,
}

impl ReplayGuard {
    pub fn new(window_secs: u64, max_entries: usize) -> Self {
        Self {
            window_secs: window_secs.max(1),
            max_entries: max_entries.max(1),
            state: Mutex::new(ReplayState {
                seen: HashMap::new(),
                wal: None,
                since_prune: 0,
            }),
        }
    }

    /// Open a guard, optionally restoring from a JSONL state file. A malformed
    /// or oversized state file is a startup error: fail closed.
    pub fn open(
        window_secs: u64,
        max_entries: usize,
        state_path: Option<&std::path::Path>,
    ) -> Result<Self, ReplayError> {
        let window_secs = window_secs.max(1);
        let max_entries = max_entries.max(1);
        let mut seen = HashMap::new();
        let mut wal = None;

        if let Some(path) = state_path {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            let now = unix_now();
            if path.exists() {
                let file = std::fs::File::open(path)?;
                for (index, line) in std::io::BufReader::new(file).lines().enumerate() {
                    let line = line?;
                    if line.trim().is_empty() {
                        continue;
                    }
                    let record: PersistedNonce = serde_json::from_str(&line).map_err(|error| {
                        ReplayError::Persistence(format!(
                            "malformed replay state at line {}: {error}",
                            index + 1
                        ))
                    })?;
                    let bytes = hex::decode(&record.nonce).map_err(|_| {
                        ReplayError::Persistence(format!(
                            "invalid nonce in replay state at line {}",
                            index + 1
                        ))
                    })?;
                    let nonce: [u8; NONCE_LEN] = bytes.try_into().map_err(|_| {
                        ReplayError::Persistence(format!(
                            "wrong nonce length in replay state at line {}",
                            index + 1
                        ))
                    })?;
                    if record.expires_at_unix > now {
                        seen.entry(nonce)
                            .and_modify(|expires: &mut u64| {
                                *expires = (*expires).max(record.expires_at_unix);
                            })
                            .or_insert(record.expires_at_unix);
                    }
                }
            }
            if seen.len() > max_entries {
                return Err(ReplayError::Persistence(format!(
                    "replay state holds {} live entries, exceeding max_replay_entries {max_entries}",
                    seen.len()
                )));
            }
            rewrite_state(path, &seen)?;
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)?;
            wal = Some(Wal {
                path: path.to_path_buf(),
                file,
                lines: seen.len(),
            });
        }

        Ok(Self {
            window_secs,
            max_entries,
            state: Mutex::new(ReplayState {
                seen,
                wal,
                since_prune: 0,
            }),
        })
    }

    pub fn window_secs(&self) -> u64 {
        self.window_secs
    }

    /// Cheapest check first: is the timestamp inside the allowed window?
    pub fn timestamp_is_fresh(&self, timestamp: u64, now: u64) -> bool {
        now.abs_diff(timestamp) <= self.window_secs
    }

    /// Record a nonce after the signature has been verified. Duplicates and
    /// overflow are rejected. Expired records are swept lazily, every
    /// `PRUNE_INTERVAL` accepted nonces and whenever the map is full, so the
    /// hot path does not pay an O(N) scan on every request.
    pub fn record_nonce(&self, nonce: [u8; NONCE_LEN], now: u64) -> Result<(), ReplayError> {
        let mut state = self.state.lock().map_err(|_| ReplayError::Poisoned)?;

        if state.seen.contains_key(&nonce) {
            return Err(ReplayError::DuplicateNonce);
        }
        if state.seen.len() >= self.max_entries || state.since_prune >= PRUNE_INTERVAL {
            state.seen.retain(|_, expires_at| *expires_at > now);
            state.since_prune = 0;
        }
        if state.seen.len() >= self.max_entries {
            return Err(ReplayError::CacheExhausted);
        }
        let expires_at = now.saturating_add(self.window_secs.saturating_mul(2));
        state.seen.insert(nonce, expires_at);
        state.since_prune = state.since_prune.saturating_add(1);

        let ReplayState { seen, wal, .. } = &mut *state;
        if let Some(wal) = wal.as_mut() {
            let record = PersistedNonce {
                nonce: hex::encode(nonce),
                expires_at_unix: expires_at,
            };
            let mut line = serde_json::to_string(&record).map_err(|error| {
                ReplayError::Persistence(format!("could not encode replay record: {error}"))
            })?;
            line.push('\n');
            wal.file.write_all(line.as_bytes())?;
            wal.file.flush()?;
            wal.lines = wal.lines.saturating_add(1);

            if wal.lines > self.max_entries.saturating_mul(2) {
                rewrite_state(&wal.path, seen)?;
                wal.file = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&wal.path)?;
                wal.lines = seen.len();
            }
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.state.lock().map(|state| state.seen.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn rewrite_state(
    path: &std::path::Path,
    seen: &HashMap<[u8; NONCE_LEN], u64>,
) -> Result<(), ReplayError> {
    let tmp = state_temp_path(path);
    {
        let file = std::fs::File::create(&tmp)?;
        let mut writer = std::io::BufWriter::new(file);
        for (nonce, expires_at) in seen {
            let record = PersistedNonce {
                nonce: hex::encode(nonce),
                expires_at_unix: *expires_at,
            };
            let line = serde_json::to_string(&record).map_err(|error| {
                ReplayError::Persistence(format!("could not encode replay record: {error}"))
            })?;
            writer.write_all(line.as_bytes())?;
            writer.write_all(b"\n")?;
        }
        writer.flush()?;
        writer.get_ref().sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Crash-safe compaction target: same directory as the state file, unique per
/// process so concurrent writers or stale files cannot collide.
fn state_temp_path(path: &std::path::Path) -> std::path::PathBuf {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "replay".to_string());
    path.with_file_name(format!(".{name}.tmp.{}", std::process::id()))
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
    fn replay_state_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay.jsonl");
        let nonce = [7u8; NONCE_LEN];
        {
            let guard = ReplayGuard::open(300, 100, Some(&path)).unwrap();
            guard.record_nonce(nonce, unix_now()).unwrap();
        }
        assert!(path.exists());
        let reopened = ReplayGuard::open(300, 100, Some(&path)).unwrap();
        assert_eq!(
            reopened.record_nonce(nonce, unix_now()),
            Err(ReplayError::DuplicateNonce)
        );
    }

    #[test]
    fn replay_state_prunes_expired_records_on_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay.jsonl");
        let nonce = [9u8; NONCE_LEN];
        {
            let guard = ReplayGuard::open(1, 100, Some(&path)).unwrap();
            // Far in the past: expiry is 1_002, long before the real clock.
            guard.record_nonce(nonce, 1_000).unwrap();
        }
        let reopened = ReplayGuard::open(1, 100, Some(&path)).unwrap();
        assert_eq!(reopened.len(), 0);
        reopened.record_nonce(nonce, unix_now()).unwrap();
    }

    #[test]
    fn malformed_replay_state_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay.jsonl");
        std::fs::write(&path, "not json\n").unwrap();
        assert!(matches!(
            ReplayGuard::open(300, 100, Some(&path)),
            Err(ReplayError::Persistence(_))
        ));
    }

    #[test]
    fn uppercase_nonce_canonicalizes_in_the_signed_message() {
        let upper = "AABBCCDDEEFF00112233445566778899";
        let lower = upper.to_ascii_lowercase();
        assert_eq!(
            envelope_message(1_700_000_000, upper, b"x"),
            envelope_message(1_700_000_000, &lower, b"x")
        );

        let keypair = keypair();
        let signature = keypair.sign(1_700_000_000, upper, b"x").unwrap();
        keypair
            .verify(1_700_000_000, &lower, b"x", &signature)
            .unwrap();
        let signature = keypair.sign(1_700_000_000, &lower, b"x").unwrap();
        keypair
            .verify(1_700_000_000, upper, b"x", &signature)
            .unwrap();
    }

    #[test]
    fn replay_guard_sweeps_expired_entries_lazily() {
        let guard = ReplayGuard::new(1, 100_000);
        for i in 0..600u64 {
            let mut nonce = [0u8; NONCE_LEN];
            nonce[..8].copy_from_slice(&i.to_le_bytes());
            guard.record_nonce(nonce, i * 10).unwrap();
        }
        // Every entry expires 2 seconds after insertion, so only the current
        // prune interval can still be resident.
        assert!(guard.len() <= PRUNE_INTERVAL);
    }

    #[test]
    fn oversized_replay_state_on_load_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay.jsonl");
        let now = unix_now();
        let mut text = String::new();
        for seed in 1u8..=3 {
            let record = PersistedNonce {
                nonce: hex::encode([seed; NONCE_LEN]),
                expires_at_unix: now + 10_000,
            };
            text.push_str(&serde_json::to_string(&record).unwrap());
            text.push('\n');
        }
        std::fs::write(&path, text).unwrap();

        assert!(matches!(
            ReplayGuard::open(300, 2, Some(&path)),
            Err(ReplayError::Persistence(_))
        ));
    }

    #[test]
    fn wal_compacts_after_twice_the_capacity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay.jsonl");
        let guard = ReplayGuard::open(1, 2, Some(&path)).unwrap();
        let base = unix_now();
        for i in 0..5u8 {
            let nonce = [i + 1; NONCE_LEN];
            guard.record_nonce(nonce, base + u64::from(i) * 10).unwrap();
        }

        let lines: Vec<String> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(str::to_string)
            .collect();
        assert_eq!(lines.len(), 1, "compaction did not rewrite the WAL");
        let last: PersistedNonce = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(last.nonce, hex::encode([5u8; NONCE_LEN]));

        let leftovers: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp."))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temporary files leaked: {leftovers:?}"
        );

        let reopened = ReplayGuard::open(1, 2, Some(&path)).unwrap();
        assert_eq!(
            reopened.record_nonce([5u8; NONCE_LEN], unix_now()),
            Err(ReplayError::DuplicateNonce)
        );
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
