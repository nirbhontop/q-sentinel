//! Tamper-evident audit log.
//!
//! Each blocked request or verification failure appends one JSON line:
//!
//! ```json
//! {"seq":1,"ts_unix":1700000000,"event":"nonce_replay",
//!  "detail":"nonce=...","prev_hash":"00..00","hash":"ab..cd"}
//! ```
//!
//! `hash = SHA3-256(prev_hash_bytes || seq_le || ts_le || event || 0x1f ||
//! detail)`. `prev_hash` links to the previous entry, so editing, deleting, or
//! reordering any entry breaks verification from that point onward. The log is
//! opened only after an existing chain verifies; a tampered log refuses to
//! start rather than silently extending a broken chain.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use thiserror::Error;

const GENESIS_HASH: [u8; 32] = [0u8; 32];
const FIELD_SEPARATOR: u8 = 0x1f;

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("audit log I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("audit chain broken at line {line}: {reason}")]
    BrokenChain { line: u64, reason: String },
    #[error("audit log lock is poisoned")]
    Poisoned,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub ts_unix: u64,
    pub event: String,
    pub detail: String,
    pub prev_hash: String,
    pub hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditReport {
    pub entries: u64,
    pub last_hash: String,
}

struct AuditState {
    file: File,
    prev: [u8; 32],
    seq: u64,
}

/// Append-only, hash-chained log guarded by a mutex.
pub struct AuditLog {
    path: PathBuf,
    state: Mutex<AuditState>,
}

impl AuditLog {
    /// Open (or create) the log. If it already exists, the complete chain is
    /// verified first; a tampered log is a startup error.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, AuditError> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let (prev, seq) = if path.exists() && std::fs::metadata(&path)?.len() > 0 {
            let report = verify_chain(&path)?;
            let digest = hex::decode(&report.last_hash).map_err(|_| AuditError::BrokenChain {
                line: report.entries,
                reason: "terminal hash is not valid hex".into(),
            })?;
            let bytes: [u8; 32] =
                digest
                    .as_slice()
                    .try_into()
                    .map_err(|_| AuditError::BrokenChain {
                        line: report.entries,
                        reason: "terminal hash is not 32 bytes".into(),
                    })?;
            (bytes, report.entries)
        } else {
            (GENESIS_HASH, 0)
        };

        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(Self {
            path,
            state: Mutex::new(AuditState { file, prev, seq }),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append one event. The line is flushed and fsynced before returning so a
    /// blocked request survives an immediate process kill or power loss.
    pub fn record(&self, event: &str, detail: &str) -> Result<(), AuditError> {
        let mut state = self.state.lock().map_err(|_| AuditError::Poisoned)?;
        state.seq = state.seq.saturating_add(1);
        let ts_unix = unix_now();
        let hash = compute_hash(&state.prev, state.seq, ts_unix, event, detail);

        let entry = AuditEntry {
            seq: state.seq,
            ts_unix,
            event: event.to_string(),
            detail: detail.to_string(),
            prev_hash: hex::encode(state.prev),
            hash: hex::encode(hash),
        };
        let mut line = serde_json::to_string(&entry)
            .map_err(|error| AuditError::Io(std::io::Error::other(error)))?;
        line.push('\n');
        {
            let mut writer = BufWriter::new(&mut state.file);
            writer.write_all(line.as_bytes())?;
            writer.flush()?;
        }
        state.file.sync_data()?;
        state.prev = hash;
        Ok(())
    }
}

/// Verify a complete audit log. Returns the number of entries and the terminal
/// hash; fails on the first broken link or recomputed-hash mismatch.
pub fn verify_chain(path: impl AsRef<Path>) -> Result<AuditReport, AuditError> {
    let file = File::open(path.as_ref())?;
    let reader = BufReader::new(file);
    let mut expected_prev = GENESIS_HASH;
    let mut expected_seq = 1u64;

    for (index, line) in reader.lines().enumerate() {
        let line_number = index as u64 + 1;
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let entry: AuditEntry =
            serde_json::from_str(&line).map_err(|error| AuditError::BrokenChain {
                line: line_number,
                reason: format!("line is not a valid audit entry: {error}"),
            })?;

        if entry.seq != expected_seq {
            return Err(AuditError::BrokenChain {
                line: line_number,
                reason: format!("expected seq {expected_seq}, found {}", entry.seq),
            });
        }
        if entry.prev_hash != hex::encode(expected_prev) {
            return Err(AuditError::BrokenChain {
                line: line_number,
                reason: "prev_hash does not match the previous entry".into(),
            });
        }
        let recomputed = compute_hash(
            &expected_prev,
            entry.seq,
            entry.ts_unix,
            &entry.event,
            &entry.detail,
        );
        if entry.hash != hex::encode(recomputed) {
            return Err(AuditError::BrokenChain {
                line: line_number,
                reason: "recomputed hash does not match the recorded hash".into(),
            });
        }

        expected_prev = recomputed;
        expected_seq = expected_seq.saturating_add(1);
    }

    Ok(AuditReport {
        entries: expected_seq - 1,
        last_hash: hex::encode(expected_prev),
    })
}

fn compute_hash(prev: &[u8; 32], seq: u64, ts_unix: u64, event: &str, detail: &str) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(prev);
    hasher.update(seq.to_le_bytes());
    hasher.update(ts_unix.to_le_bytes());
    hasher.update(event.as_bytes());
    hasher.update([FIELD_SEPARATOR]);
    hasher.update(detail.as_bytes());
    hasher.finalize().into()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_grows_and_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&path).unwrap();
        log.record("policy_override_attempt", "header=x-allow-classical")
            .unwrap();
        log.record("nonce_replay", "nonce=00112233445566778899aabbccddeeff")
            .unwrap();

        let report = verify_chain(&path).unwrap();
        assert_eq!(report.entries, 2);

        // Reopening continues the same chain.
        drop(log);
        let log = AuditLog::open(&path).unwrap();
        log.record("revoked_key", "fingerprint=deadbeef").unwrap();
        assert_eq!(verify_chain(&path).unwrap().entries, 3);
    }

    #[test]
    fn edited_entry_breaks_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&path).unwrap();
        log.record("envelope_signature_invalid", "reason=verify")
            .unwrap();
        log.record("nonce_replay", "nonce=aa").unwrap();
        drop(log);

        let original = std::fs::read_to_string(&path).unwrap();
        let tampered = original.replacen("nonce_replay", "policy_override_attempt", 1);
        assert_ne!(original, tampered);
        std::fs::write(&path, tampered).unwrap();

        let error = verify_chain(&path).unwrap_err();
        assert!(matches!(error, AuditError::BrokenChain { .. }));
    }

    #[test]
    fn deleted_entry_breaks_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&path).unwrap();
        log.record("a", "1").unwrap();
        log.record("b", "2").unwrap();
        log.record("c", "3").unwrap();
        drop(log);

        let lines: Vec<String> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        std::fs::write(&path, format!("{}\n{}\n", lines[0], lines[2])).unwrap();
        assert!(verify_chain(&path).is_err());
    }

    #[test]
    fn refuses_to_open_a_tampered_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&path).unwrap();
        log.record("nonce_replay", "nonce=aa").unwrap();
        drop(log);

        let tampered = std::fs::read_to_string(&path)
            .unwrap()
            .replacen("nonce=aa", "nonce=bb", 1);
        std::fs::write(&path, tampered).unwrap();
        assert!(AuditLog::open(&path).is_err());
    }

    #[test]
    fn reordered_lines_and_mutated_prev_hash_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&path).unwrap();
        log.record("a", "1").unwrap();
        log.record("b", "2").unwrap();
        log.record("c", "3").unwrap();
        drop(log);

        let lines: Vec<String> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        std::fs::write(&path, format!("{}\n{}\n{}\n", lines[0], lines[2], lines[1])).unwrap();
        assert!(matches!(
            verify_chain(&path),
            Err(AuditError::BrokenChain { .. })
        ));
        assert!(AuditLog::open(&path).is_err());

        let second = dir.path().join("mutated-prev.jsonl");
        let log = AuditLog::open(&second).unwrap();
        log.record("a", "1").unwrap();
        log.record("b", "2").unwrap();
        drop(log);

        let mut entries: Vec<serde_json::Value> = std::fs::read_to_string(&second)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let original_prev = entries[1]["prev_hash"].as_str().unwrap().to_string();
        let mut bytes: Vec<u8> = hex::decode(&original_prev).unwrap();
        bytes[0] ^= 0xff;
        entries[1]["prev_hash"] = serde_json::Value::String(hex::encode(bytes));
        let rewritten: String = entries
            .iter()
            .map(|entry| format!("{}\n", serde_json::to_string(entry).unwrap()))
            .collect();
        std::fs::write(&second, rewritten).unwrap();

        assert!(matches!(
            verify_chain(&second),
            Err(AuditError::BrokenChain { .. })
        ));
        assert!(AuditLog::open(&second).is_err());
    }
}
