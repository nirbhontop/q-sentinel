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

use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use fs2::FileExt;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Generate, Keypair, MlDsa65, Signature as MlDsaSignature,
    Signer, SigningKey, Verifier, VerifyingKey,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use thiserror::Error;
use zeroize::Zeroize;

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

const DOMAIN: &[u8] = b"q-sentinel-envelope-v2\n";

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

/// A generated ML-DSA-65 keypair. The seed is the only secret; the verifying
/// key is stored encoded exactly as it travels in the header.
pub struct EnvelopeKeypair {
    seed: [u8; ML_DSA_65_SEED_LEN],
    verifying_key: Vec<u8>,
}

impl Drop for EnvelopeKeypair {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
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

    /// Sign one canonical request envelope.
    pub fn sign(&self, context: &EnvelopeContext<'_>) -> Result<Vec<u8>, CryptoError> {
        let signing_key = SigningKey::<MlDsa65>::from_seed((&self.seed).into());
        let message = envelope_message(context)?;
        Ok(signing_key.sign(&message).encode().to_vec())
    }

    pub fn verify(
        &self,
        context: &EnvelopeContext<'_>,
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        verify_signature(&self.verifying_key, context, signature)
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
    let digest = body_digest(context.body);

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

const KEY_CACHE_CAP: usize = 64;

type KeyCache = Mutex<HashMap<Vec<u8>, std::sync::Arc<VerifyingKey<MlDsa65>>>>;

/// Decoding a verifying key expands the public matrix, which costs a real
/// slice of each verification. Callers reuse a handful of keys, so decoded keys
/// are cached (bounded; cleared when full so attacker-chosen keys cannot grow
/// memory). The cache holds public data only and never changes a verdict.
fn cached_verifying_key(
    public_key: &[u8],
) -> Result<std::sync::Arc<VerifyingKey<MlDsa65>>, CryptoError> {
    static CACHE: std::sync::OnceLock<KeyCache> = std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(map) = cache.lock() {
        if let Some(key) = map.get(public_key) {
            return Ok(std::sync::Arc::clone(key));
        }
    }
    let encoded_key = EncodedVerifyingKey::<MlDsa65>::try_from(public_key)
        .map_err(|_| CryptoError::PublicKeyLength)?;
    let key = std::sync::Arc::new(VerifyingKey::<MlDsa65>::decode(&encoded_key));
    if let Ok(mut map) = cache.lock() {
        if map.len() >= KEY_CACHE_CAP {
            map.clear();
        }
        map.insert(public_key.to_vec(), std::sync::Arc::clone(&key));
    }
    Ok(key)
}

/// Verify a detached ML-DSA-65 signature over the canonical v2 envelope.
pub fn verify_signature(
    public_key: &[u8],
    context: &EnvelopeContext<'_>,
    signature: &[u8],
) -> Result<(), CryptoError> {
    let verifying_key = cached_verifying_key(public_key)?;

    let encoded_signature = EncodedSignature::<MlDsa65>::try_from(signature)
        .map_err(|_| CryptoError::SignatureLength)?;
    let signature = MlDsaSignature::<MlDsa65>::decode(&encoded_signature)
        .ok_or(CryptoError::SignatureEncoding)?;

    let message = envelope_message(context)?;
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
    path: PathBuf,
    file: std::fs::File,
    lines: usize,
    /// Current file length, tracked in memory so appends need no `metadata()`
    /// syscall. Only mutated under the state lock, the sole appender.
    len: u64,
    /// Held for the lifetime of the guard. A second process cannot open the
    /// same replay state; cross-process nonce races are impossible.
    _lock: std::fs::File,
}

struct ReplayState {
    seen: HashMap<[u8; NONCE_LEN], u64>,
    wal: Option<Wal>,
    since_prune: usize,
    /// Number of WAL appends written (not necessarily synced) so far.
    write_gen: u64,
}

/// Thread-safe, bounded nonce cache with an optional crash-safe WAL.
///
/// A nonce is remembered for twice the replay window from the moment it is
/// accepted: a fresh timestamp may be up to `window` seconds in the future, so
/// a signed request using this nonce can remain timestamp-valid for at most
/// `window` more seconds after now.
///
/// The in-memory map never exceeds `max_entries`; a flood is rejected with
/// `CacheExhausted` instead of silently evicting live replay evidence. With a
/// state path, the guard takes an exclusive lock file for the process lifetime,
/// appends and fsyncs each accepted nonce before it is treated as accepted, and
/// rejects malformed complete records. An incomplete trailing record (crash
/// during append) is truncated because it was never acknowledged.
pub struct ReplayGuard {
    window_secs: u64,
    max_entries: usize,
    state: Mutex<ReplayState>,
    /// Highest `write_gen` known durable. Also serializes fsync leaders so one
    /// `sync_data` covers every append written before it (group commit).
    synced_gen: Mutex<u64>,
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
                write_gen: 0,
            }),
            synced_gen: Mutex::new(0),
        }
    }

    /// Open a guard, optionally restoring from a JSONL state file. A malformed
    /// or oversized state file is a startup error: fail closed.
    pub fn open(
        window_secs: u64,
        max_entries: usize,
        state_path: Option<&Path>,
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
            let lock = acquire_state_lock(path)?;
            drop_incomplete_trailing_record(path)?;
            let now = unix_now();
            if path.exists() {
                let file = std::fs::File::open(path)?;
                for (index, line) in std::io::BufReader::new(file).lines().enumerate() {
                    let line = line?;
                    if line.trim().is_empty() {
                        return Err(ReplayError::Persistence(format!(
                            "blank line in replay state at line {}",
                            index + 1
                        )));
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
            let len = file.metadata()?.len();
            wal = Some(Wal {
                path: path.to_path_buf(),
                file,
                lines: seen.len(),
                len,
                _lock: lock,
            });
        }

        Ok(Self {
            window_secs,
            max_entries,
            state: Mutex::new(ReplayState {
                seen,
                wal,
                since_prune: 0,
                write_gen: 0,
            }),
            synced_gen: Mutex::new(0),
        })
    }

    pub fn window_secs(&self) -> u64 {
        self.window_secs
    }

    /// Cheapest check first: is the timestamp inside the allowed window?
    pub fn timestamp_is_fresh(&self, timestamp: u64, now: u64) -> bool {
        now.abs_diff(timestamp) <= self.window_secs
    }

    /// Record a nonce after signature verification. The nonce is persisted and
    /// fsynced before it becomes accepted in memory; on a persistence error the
    /// request fails closed and nothing is inserted.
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

        let mut my_gen = 0;
        let ReplayState { wal, write_gen, .. } = &mut *state;
        if let Some(wal) = wal.as_mut() {
            let record = PersistedNonce {
                nonce: hex::encode(nonce),
                expires_at_unix: expires_at,
            };
            let mut line = serde_json::to_string(&record).map_err(|error| {
                ReplayError::Persistence(format!("could not encode replay record: {error}"))
            })?;
            line.push('\n');
            // A short or failed append is truncated back so the next startup
            // does not choke on a fragment from a record never acknowledged.
            let start = wal.len;
            let write_result = wal
                .file
                .write_all(line.as_bytes())
                .and_then(|()| wal.file.flush());
            if let Err(error) = write_result {
                let _ = wal.file.set_len(start);
                return Err(error.into());
            }
            wal.len = start + line.len() as u64;
            wal.lines = wal.lines.saturating_add(1);
            *write_gen += 1;
            my_gen = *write_gen;
        }

        // Reserve in memory before the fsync so a concurrent duplicate is
        // rejected while this append is in flight. If the sync fails the nonce
        // stays burned (fail closed) and the request is refused.
        state.seen.insert(nonce, expires_at);
        state.since_prune = state.since_prune.saturating_add(1);

        let ReplayState { seen, wal, .. } = &mut *state;
        if let Some(wal) = wal.as_mut() {
            if wal.lines > self.max_entries.saturating_mul(2) {
                // The rewrite fsyncs the compacted file, which already
                // contains every entry written so far.
                rewrite_state(&wal.path, seen)?;
                wal.file = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&wal.path)?;
                wal.lines = seen.len();
                wal.len = wal.file.metadata()?.len();
            }
        }
        drop(state);

        if my_gen != 0 {
            self.sync_through(my_gen)?;
        }
        Ok(())
    }

    /// Group commit: make every append up to `target` durable. One leader
    /// fsyncs on behalf of all appends written before it; followers whose
    /// generation is already covered return without touching the disk.
    fn sync_through(&self, target: u64) -> Result<(), ReplayError> {
        let mut synced = self.synced_gen.lock().map_err(|_| ReplayError::Poisoned)?;
        if *synced >= target {
            return Ok(());
        }
        let (handle, covers) = {
            let state = self.state.lock().map_err(|_| ReplayError::Poisoned)?;
            let wal = state.wal.as_ref().ok_or(ReplayError::Poisoned)?;
            (wal.file.try_clone()?, state.write_gen)
        };
        handle.sync_data()?;
        *synced = (*synced).max(covers);
        Ok(())
    }

    /// True when accepted nonces are persisted, i.e. `record_nonce` can block
    /// on disk and should run off the async reactor.
    pub fn is_persistent(&self) -> bool {
        self.state
            .lock()
            .map(|state| state.wal.is_some())
            .unwrap_or(false)
    }

    pub fn len(&self) -> usize {
        self.state.lock().map(|state| state.seen.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn state_lock_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "replay".to_string());
    path.with_file_name(format!(".{name}.lock"))
}

fn acquire_state_lock(path: &Path) -> Result<std::fs::File, ReplayError> {
    let lock_path = state_lock_path(path);
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    lock.try_lock_exclusive().map_err(|_| {
        ReplayError::Persistence(format!(
            "replay state {} is locked by another process",
            path.display()
        ))
    })?;
    Ok(lock)
}

/// A crash can leave a final record without its terminating newline. That
/// record was never acknowledged (fsync happens after the full line write), so
/// truncating it is safe. Complete malformed records still fail closed.
fn drop_incomplete_trailing_record(path: &Path) -> Result<(), ReplayError> {
    if !path.exists() {
        return Ok(());
    }
    let data = std::fs::read(path)?;
    if data.is_empty() || data.last() == Some(&b'\n') {
        return Ok(());
    }
    let complete_len = data
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map(|index| index + 1)
        .unwrap_or(0);
    eprintln!(
        "q-sentinel: truncating {} bytes of incomplete trailing replay state",
        data.len().saturating_sub(complete_len)
    );
    let file = std::fs::OpenOptions::new().write(true).open(path)?;
    file.set_len(complete_len as u64)?;
    file.sync_all()?;
    Ok(())
}

fn rewrite_state(path: &Path, seen: &HashMap<[u8; NONCE_LEN], u64>) -> Result<(), ReplayError> {
    let tmp = state_temp_path(path);
    {
        let file = std::fs::File::create_new(&tmp)?;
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

/// Crash-safe compaction target: same directory as the state file, random per
/// attempt so stale files or concurrent writers cannot collide.
fn state_temp_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "replay".to_string());
    let mut suffix = [0u8; 8];
    OsRng.fill_bytes(&mut suffix);
    path.with_file_name(format!(".{name}.tmp.{}", hex::encode(suffix)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context<'a>(body: &'a [u8], nonce: &'a str) -> EnvelopeContext<'a> {
        EnvelopeContext {
            method: "POST",
            path: "/mcp",
            query: "",
            content_type: "application/json",
            timestamp: 1_700_000_000,
            nonce,
            body,
        }
    }

    fn keypair() -> EnvelopeKeypair {
        EnvelopeKeypair::generate()
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let keypair = keypair();
        let nonce = hex::encode(generate_nonce());
        let ctx = context(br#"{"jsonrpc":"2.0"}"#, &nonce);
        let signature = keypair.sign(&ctx).unwrap();
        assert_eq!(signature.len(), ML_DSA_65_SIGNATURE_LEN);
        keypair.verify(&ctx, &signature).unwrap();
    }

    #[test]
    fn every_bound_field_is_authenticated() {
        let keypair = keypair();
        let nonce = hex::encode(generate_nonce());
        let body = br#"{"jsonrpc":"2.0","method":"tools/call"}"#;
        let signature = keypair.sign(&context(body, &nonce)).unwrap();

        let mutations: [EnvelopeContext<'_>; 6] = [
            EnvelopeContext {
                method: "PUT",
                ..context(body, &nonce)
            },
            EnvelopeContext {
                path: "/other",
                ..context(body, &nonce)
            },
            EnvelopeContext {
                query: "x=1",
                ..context(body, &nonce)
            },
            EnvelopeContext {
                content_type: "text/plain",
                ..context(body, &nonce)
            },
            EnvelopeContext {
                timestamp: 1_700_000_001,
                ..context(body, &nonce)
            },
            EnvelopeContext {
                nonce: "00",
                ..context(body, &nonce)
            },
        ];
        for mutation in mutations {
            assert!(
                keypair.verify(&mutation, &signature).is_err(),
                "mutation was accepted: {mutation:?}"
            );
        }
        let tampered_body = br#"{"jsonrpc":"2.0","method":"tools/call","params":{}}"#;
        assert!(keypair
            .verify(&context(tampered_body, &nonce), &signature)
            .is_err());
    }

    #[test]
    fn field_boundaries_are_unambiguous() {
        let nonce = "aa".repeat(NONCE_LEN);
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

    #[test]
    fn malformed_fields_are_rejected() {
        let nonce = "aa".repeat(NONCE_LEN);
        let base = context(b"x", &nonce);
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

    #[test]
    fn wrong_key_and_bad_lengths_are_rejected() {
        let signer = keypair();
        let other = keypair();
        let nonce = hex::encode(generate_nonce());
        let ctx = context(b"x", &nonce);
        let signature = signer.sign(&ctx).unwrap();
        assert_eq!(
            other.verify(&ctx, &signature),
            Err(CryptoError::InvalidSignature)
        );
        assert_eq!(
            verify_signature(&[0u8; 10], &ctx, &signature),
            Err(CryptoError::PublicKeyLength)
        );
        assert_eq!(
            signer.verify(&ctx, &[0u8; 5]),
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
    fn uppercase_nonce_canonicalizes_in_the_signed_message() {
        let upper = "AABBCCDDEEFF00112233445566778899";
        let lower = upper.to_ascii_lowercase();
        assert_eq!(
            envelope_message(&context(b"x", upper)).unwrap(),
            envelope_message(&context(b"x", &lower)).unwrap()
        );

        let keypair = keypair();
        let signature = keypair.sign(&context(b"x", upper)).unwrap();
        keypair.verify(&context(b"x", &lower), &signature).unwrap();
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
    fn replay_state_excludes_other_processes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay.jsonl");
        let _guard = ReplayGuard::open(300, 100, Some(&path)).unwrap();
        assert!(matches!(
            ReplayGuard::open(300, 100, Some(&path)),
            Err(ReplayError::Persistence(_))
        ));
    }

    #[test]
    fn replay_state_prunes_expired_records_on_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay.jsonl");
        let nonce = [9u8; NONCE_LEN];
        {
            let guard = ReplayGuard::open(1, 100, Some(&path)).unwrap();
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
    fn blank_replay_state_line_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay.jsonl");
        std::fs::write(&path, "\n").unwrap();
        assert!(matches!(
            ReplayGuard::open(300, 100, Some(&path)),
            Err(ReplayError::Persistence(_))
        ));
    }

    #[test]
    fn incomplete_trailing_record_is_truncated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay.jsonl");
        let now = unix_now();
        let complete = PersistedNonce {
            nonce: hex::encode([1u8; NONCE_LEN]),
            expires_at_unix: now + 10_000,
        };
        let mut text = serde_json::to_string(&complete).unwrap();
        text.push('\n');
        text.push_str("{\"nonce\":\"02");
        std::fs::write(&path, text).unwrap();

        let guard = ReplayGuard::open(300, 100, Some(&path)).unwrap();
        assert_eq!(
            guard.record_nonce([1u8; NONCE_LEN], now),
            Err(ReplayError::DuplicateNonce)
        );
        let reloaded = std::fs::read_to_string(&path).unwrap();
        assert!(reloaded.ends_with('\n'));
        assert!(!reloaded.contains("{\"nonce\":\"02"));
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

        drop(guard);
        let reopened = ReplayGuard::open(1, 2, Some(&path)).unwrap();
        assert_eq!(
            reopened.record_nonce([5u8; NONCE_LEN], unix_now()),
            Err(ReplayError::DuplicateNonce)
        );
    }

    #[test]
    fn replay_guard_sweeps_expired_entries_lazily() {
        let guard = ReplayGuard::new(1, 100_000);
        for i in 0..600u64 {
            let mut nonce = [0u8; NONCE_LEN];
            nonce[..8].copy_from_slice(&i.to_le_bytes());
            guard.record_nonce(nonce, i * 10).unwrap();
        }
        assert!(guard.len() <= PRUNE_INTERVAL);
    }

    #[test]
    fn concurrent_duplicate_records_accept_exactly_one() {
        let guard = std::sync::Arc::new(ReplayGuard::new(300, 1_000));
        let nonce = [4u8; NONCE_LEN];
        let mut handles = Vec::new();
        for _ in 0..16 {
            let guard = std::sync::Arc::clone(&guard);
            handles.push(std::thread::spawn(move || guard.record_nonce(nonce, 1_600)));
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| **result == Err(ReplayError::DuplicateNonce))
                .count(),
            15
        );
    }

    #[test]
    fn verify_cost_is_measured_not_guessed() {
        let keypair = keypair();
        let nonce = hex::encode(generate_nonce());
        let body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let ctx = context(body, &nonce);
        let signature = keypair.sign(&ctx).unwrap();

        let iterations = 200;
        let started = std::time::Instant::now();
        for _ in 0..iterations {
            keypair.verify(&ctx, &signature).unwrap();
        }
        let per_verify_us = started.elapsed().as_micros() as f64 / iterations as f64;
        println!("ML-DSA-65 verify: {per_verify_us:.1} us/op over {iterations} ops");
        assert!(per_verify_us < 100_000.0);
    }
}

#[cfg(test)]
mod group_commit_tests {
    use super::*;

    #[test]
    fn persistent_concurrent_records_are_all_durable_and_unique() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay.jsonl");
        let guard = std::sync::Arc::new(ReplayGuard::open(60, 10_000, Some(&path)).unwrap());
        let now = unix_now();
        let started = std::time::Instant::now();
        let handles: Vec<_> = (0..16u8)
            .map(|t| {
                let guard = std::sync::Arc::clone(&guard);
                std::thread::spawn(move || {
                    for i in 0..50u8 {
                        let mut nonce = [0u8; NONCE_LEN];
                        nonce[0] = t;
                        nonce[1] = i;
                        guard.record_nonce(nonce, now).unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        println!(
            "800 durable nonces from 16 threads: {:?}",
            started.elapsed()
        );
        drop(guard);
        let reopened = ReplayGuard::open(60, 10_000, Some(&path)).unwrap();
        assert_eq!(reopened.len(), 800);
    }
}
