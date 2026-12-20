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
//!
//! Tamper-evidence scope is exact: the chain proves that no interior entry was
//! altered, inserted, deleted, or reordered *relative to the file as it exists*.
//! It does **not** protect against an attacker who rewrites the entire file and
//! recomputes every hash from genesis. That is what the `--expect-hash` anchor
//! is for: record the terminal hash out of band (CI, another host, a signed
//! release note) and pass it to `q-sentinel audit-check --expect-hash`. An
//! attacker who can rewrite the whole log cannot forge the anchor.
//!
//! The log file is held with an exclusive advisory lock for the process
//! lifetime; a second process that tries to open the same log fails closed.

use std::fs::{File, OpenOptions};
use std::io::{BufReader, Write};

use crate::bounded_io::read_line_bounded;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use subtle::ConstantTimeEq;
use thiserror::Error;

const GENESIS_HASH: [u8; 32] = [0u8; 32];
const FIELD_SEPARATOR: u8 = 0x1f;

/// Longest `detail` written to the log. Details can echo client input (a
/// JSON-RPC method, a path, a header name), so they are capped at the single
/// write choke point. Longer values keep a prefix and a byte count.
pub const MAX_DETAIL_BYTES: usize = 1024;

/// Longest line `verify_chain` accepts. A capped entry is far below this even
/// with worst-case JSON escaping (6 bytes per control character).
const MAX_LINE_BYTES: usize = 64 * 1024;

/// Cap `detail` at `MAX_DETAIL_BYTES` on a UTF-8 boundary.
pub(crate) fn cap_detail(detail: &str) -> std::borrow::Cow<'_, str> {
    if detail.len() <= MAX_DETAIL_BYTES {
        return std::borrow::Cow::Borrowed(detail);
    }
    let mut end = MAX_DETAIL_BYTES;
    while !detail.is_char_boundary(end) {
        end -= 1;
    }
    std::borrow::Cow::Owned(format!(
        "{}...[truncated {} bytes]",
        &detail[..end],
        detail.len() - end
    ))
}

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("audit log I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("audit chain broken at line {line}: {reason}")]
    BrokenChain { line: u64, reason: String },
    #[error("audit sequence number overflowed")]
    Overflow,
    #[error("audit log is locked by another process")]
    Locked,
    #[error("audit log lock is poisoned")]
    Poisoned,
    #[error("system clock is before the Unix epoch; refusing to write an audit entry")]
    Clock,
    #[error("audit log could not roll back a failed append; refusing further writes")]
    Unrecoverable,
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
    /// File length tracked in memory; avoids a metadata syscall per append.
    len: u64,
    /// Appends written so far; used for group-commit fsync.
    write_gen: u64,
    /// Set when a failed append could not be truncated back. The file tail is
    /// then unknown, so every later write is refused (fail closed).
    broken: bool,
}

/// Append-only, hash-chained log guarded by a mutex and an exclusive file lock.
pub struct AuditLog {
    path: PathBuf,
    state: Mutex<AuditState>,
    /// Highest `write_gen` known durable; serializes fsync leaders.
    synced_gen: Mutex<u64>,
    /// Held for the process lifetime; prevents two writers interleaving seq
    /// numbers into one chain, which would make the log unverifiable.
    _lock: File,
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

        let lock = acquire_lock(&path)?;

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

        let created = !path.exists();
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        if created {
            // Entries fsynced into a file whose name was never synced can
            // vanish with it after a power failure.
            file.sync_all()?;
            crate::durable::sync_parent_dir(&path)?;
        }
        let len = file.metadata()?.len();
        Ok(Self {
            path,
            state: Mutex::new(AuditState {
                file,
                prev,
                seq,
                len,
                write_gen: 0,
                broken: false,
            }),
            synced_gen: Mutex::new(0),
            _lock: lock,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append one event. The line is flushed and fsynced before returning so a
    /// blocked request survives an immediate process kill or power loss.
    pub fn record(&self, event: &str, detail: &str) -> Result<(), AuditError> {
        let detail = cap_detail(detail);
        let detail = detail.as_ref();
        let mut state = self.state.lock().map_err(|_| AuditError::Poisoned)?;
        if state.broken {
            return Err(AuditError::Unrecoverable);
        }
        // Compute the next sequence locally. A failed append must not advance
        // the in-memory sequence, or the next successful line would leave a gap
        // and verification would reject this process's own log at restart.
        let next_seq = state.seq.checked_add(1).ok_or(AuditError::Overflow)?;
        let ts_unix = crate::crypto::unix_now().map_err(|_| AuditError::Clock)?;
        let hash = compute_hash(&state.prev, next_seq, ts_unix, event, detail);

        let entry = AuditEntry {
            seq: next_seq,
            ts_unix,
            event: event.to_string(),
            detail: detail.to_string(),
            prev_hash: hex::encode(state.prev),
            hash: hex::encode(hash),
        };
        let mut line = serde_json::to_string(&entry)
            .map_err(|error| AuditError::Io(std::io::Error::other(error)))?;
        line.push('\n');

        // Capture the pre-append length so a short write can be truncated back
        // to the last durable line instead of leaving a fragment that would
        // fail verification on the next startup.
        let start = state.len;
        let write_result = state
            .file
            .write_all(line.as_bytes())
            .and_then(|()| state.file.flush());
        if let Err(error) = write_result {
            if state.file.set_len(start).is_err() {
                state.broken = true;
            }
            return Err(error.into());
        }
        // The line is written and the chain advances under the lock so order
        // is fixed; the fsync below is group-committed outside it.
        state.len = start + line.len() as u64;
        state.seq = next_seq;
        state.prev = hash;
        state.write_gen += 1;
        let my_gen = state.write_gen;
        drop(state);

        self.sync_through(my_gen)
    }

    /// One `sync_data` covers every append written before it; followers whose
    /// append is already covered return without touching the disk.
    fn sync_through(&self, target: u64) -> Result<(), AuditError> {
        let mut synced = self.synced_gen.lock().map_err(|_| AuditError::Poisoned)?;
        if *synced >= target {
            return Ok(());
        }
        let (handle, covers) = {
            let state = self.state.lock().map_err(|_| AuditError::Poisoned)?;
            (state.file.try_clone()?, state.write_gen)
        };
        handle.sync_data()?;
        *synced = (*synced).max(covers);
        Ok(())
    }
}

fn acquire_lock(path: &Path) -> Result<File, AuditError> {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "audit".to_string());
    let lock_path = path.with_file_name(format!(".{name}.lock"));
    let lock = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    lock.try_lock_exclusive().map_err(|_| AuditError::Locked)?;
    Ok(lock)
}

/// Verify a complete audit log. Returns the number of entries and the terminal
/// hash; fails on the first broken link or recomputed-hash mismatch.
///
/// An empty line is a structural corruption, not whitespace: the writer never
/// emits one, so its presence means the file was modified outside this
/// process. Verification fails closed.
pub fn verify_chain(path: impl AsRef<Path>) -> Result<AuditReport, AuditError> {
    let file = File::open(path.as_ref())?;
    let reader = BufReader::new(file);
    let mut expected_prev = GENESIS_HASH;
    let mut expected_seq = 1u64;
    let mut count = 0u64;

    let mut reader = reader;
    let mut line = Vec::new();
    let mut line_number = 0u64;
    loop {
        line_number += 1;
        let more = read_line_bounded(&mut reader, &mut line, MAX_LINE_BYTES).map_err(|error| {
            AuditError::BrokenChain {
                line: line_number,
                reason: error.to_string(),
            }
        })?;
        if !more {
            break;
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            return Err(AuditError::BrokenChain {
                line: line_number,
                reason: "blank line in audit log".into(),
            });
        }
        let entry: AuditEntry =
            serde_json::from_slice(&line).map_err(|error| AuditError::BrokenChain {
                line: line_number,
                reason: format!("line is not a valid audit entry: {error}"),
            })?;

        if entry.seq != expected_seq {
            return Err(AuditError::BrokenChain {
                line: line_number,
                reason: format!("expected seq {expected_seq}, found {}", entry.seq),
            });
        }
        if entry
            .prev_hash
            .as_bytes()
            .ct_eq(hex::encode(expected_prev).as_bytes())
            .unwrap_u8()
            == 0
        {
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
        if entry
            .hash
            .as_bytes()
            .ct_eq(hex::encode(recomputed).as_bytes())
            .unwrap_u8()
            == 0
        {
            return Err(AuditError::BrokenChain {
                line: line_number,
                reason: "recomputed hash does not match the recorded hash".into(),
            });
        }

        expected_prev = recomputed;
        expected_seq = expected_seq.checked_add(1).ok_or(AuditError::Overflow)?;
        count = count.checked_add(1).ok_or(AuditError::Overflow)?;
    }

    Ok(AuditReport {
        entries: count,
        last_hash: hex::encode(expected_prev),
    })
}

/// Verify the chain and additionally require the terminal hash to equal an
/// externally held anchor. This is the only check that defends against an
/// attacker who rewrites the whole file and recomputes every link.
pub fn verify_chain_anchored(
    path: impl AsRef<Path>,
    expected_last_hash: &str,
) -> Result<AuditReport, AuditError> {
    let report = verify_chain(path)?;
    if !report
        .last_hash
        .eq_ignore_ascii_case(expected_last_hash.trim())
    {
        return Err(AuditError::BrokenChain {
            line: report.entries,
            reason: "terminal hash does not match the external anchor".into(),
        });
    }
    Ok(report)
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

#[cfg(test)]
mod tests {
    use super::*;

    // A failed append whose rollback also failed leaves an unknown tail; the
    // log must refuse every later write instead of chaining onto it.
    #[test]
    fn broken_log_refuses_further_writes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&path).unwrap();
        log.record("a", "1").unwrap();
        log.state.lock().unwrap().broken = true;
        assert!(matches!(
            log.record("b", "2"),
            Err(AuditError::Unrecoverable)
        ));
        assert_eq!(verify_chain(&path).unwrap().entries, 1);
    }

    // Client-controlled details are capped, the cap respects UTF-8, and a
    // capped entry still verifies.
    #[test]
    fn oversized_detail_is_capped_and_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&path).unwrap();
        let huge = format!("method={}", "\u{e9}".repeat(300_000));
        log.record("jsonrpc_method_denied", &huge).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let entry: AuditEntry = serde_json::from_str(text.trim()).unwrap();
        assert!(entry.detail.len() < MAX_DETAIL_BYTES + 64);
        assert!(entry.detail.ends_with("bytes]"));
        assert_eq!(verify_chain(&path).unwrap().entries, 1);
        assert_eq!(cap_detail("short"), "short");
    }

    // A line longer than MAX_LINE_BYTES fails verification without buffering
    // the whole line.
    #[test]
    fn oversized_audit_line_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        std::fs::write(&path, format!("{}\n", "x".repeat(MAX_LINE_BYTES + 1))).unwrap();
        assert!(matches!(
            verify_chain(&path),
            Err(AuditError::BrokenChain { line: 1, .. })
        ));
        assert!(AuditLog::open(&path).is_err());
    }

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

    #[test]
    fn blank_line_is_corruption_not_whitespace() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&path).unwrap();
        log.record("a", "1").unwrap();
        drop(log);

        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, format!("{text}\n")).unwrap();
        assert!(matches!(
            verify_chain(&path),
            Err(AuditError::BrokenChain { .. })
        ));
        assert!(AuditLog::open(&path).is_err());
    }

    #[test]
    fn second_writer_cannot_share_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let _first = AuditLog::open(&path).unwrap();
        assert!(matches!(AuditLog::open(&path), Err(AuditError::Locked)));
    }

    #[test]
    fn external_anchor_rejects_full_rewrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&path).unwrap();
        log.record("a", "1").unwrap();
        log.record("b", "2").unwrap();
        let anchored = verify_chain(&path).unwrap().last_hash;
        drop(log);

        // Rewrite the file as if only the first entry ever existed. Internally
        // consistent, but the anchored terminal hash no longer matches.
        let lines: Vec<String> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        std::fs::write(&path, format!("{}\n", lines[0])).unwrap();

        assert!(
            verify_chain(&path).is_ok(),
            "truncated chain is self-consistent"
        );
        assert!(matches!(
            verify_chain_anchored(&path, &anchored),
            Err(AuditError::BrokenChain { .. })
        ));
        let current = verify_chain(&path).unwrap().last_hash;
        assert_eq!(verify_chain_anchored(&path, &current).unwrap().entries, 1);
    }

    #[test]
    fn unanchored_rewrite_is_detectable_only_by_anchor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&path).unwrap();
        log.record("a", "1").unwrap();
        log.record("b", "2").unwrap();
        drop(log);

        let original_anchor = verify_chain(&path).unwrap().last_hash;

        // Attacker truncates to the first entry, then appends a forged entry
        // with a correctly recomputed chain from that point.
        let first: AuditEntry = serde_json::from_str(
            std::fs::read_to_string(&path)
                .unwrap()
                .lines()
                .next()
                .unwrap(),
        )
        .unwrap();
        let prev = hex::decode(&first.hash).unwrap();
        let prev: [u8; 32] = prev.as_slice().try_into().unwrap();
        let forged_ts = 1_800_000_000u64;
        let forged_hash = compute_hash(&prev, 2, forged_ts, "nonce_replay", "forged");
        let forged = AuditEntry {
            seq: 2,
            ts_unix: forged_ts,
            event: "nonce_replay".into(),
            detail: "forged".into(),
            prev_hash: hex::encode(prev),
            hash: hex::encode(forged_hash),
        };
        std::fs::write(
            &path,
            format!(
                "{}\n{}\n",
                serde_json::to_string(&first).unwrap(),
                serde_json::to_string(&forged).unwrap()
            ),
        )
        .unwrap();

        assert!(
            verify_chain(&path).is_ok(),
            "hash-only chain cannot detect a recomputed rewrite"
        );
        assert!(
            verify_chain_anchored(&path, &original_anchor).is_err(),
            "anchor failed to detect a recomputed rewrite"
        );
    }
}
