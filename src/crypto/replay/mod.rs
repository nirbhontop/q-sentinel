use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::crypto::{unix_now, NONCE_LEN};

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
mod wal;

use wal::{acquire_state_lock, drop_incomplete_trailing_record, rewrite_state};

const PRUNE_INTERVAL: usize = 256;

struct Wal {
    path: PathBuf,
    file: std::fs::File,
    lines: usize,
    /// Current file length, tracked in memory so appends need no `metadata()`
    /// syscall. Only mutated under the state lock, the sole appender.
    len: u64,
    /// Set when a failed append could not be truncated back. The WAL tail is
    /// then unknown, so every later append is refused (fail closed).
    broken: bool,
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
/// A nonce is remembered for twice the replay window plus one second from the
/// moment it is accepted: a fresh timestamp may be up to `window` seconds in
/// the future, so a signed request using this nonce stays timestamp-valid
/// through `now + 2 * window` inclusive.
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
            let now = unix_now().map_err(|error| ReplayError::Persistence(error.to_string()))?;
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
                broken: false,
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
        // A timestamp is fresh while |now - ts| <= window (inclusive), so a
        // nonce accepted now can be replayed with a fresh timestamp up to and
        // including `now + 2 * window`. Entries are dropped once
        // `expires_at <= now`, so expiry is one second past that last fresh
        // second; without the `+ 1` a sweep at that second forgot the nonce.
        let expires_at = now
            .saturating_add(self.window_secs.saturating_mul(2))
            .saturating_add(1);

        let mut my_gen = 0;
        let ReplayState { wal, write_gen, .. } = &mut *state;
        if let Some(wal) = wal.as_mut() {
            if wal.broken {
                return Err(ReplayError::Persistence(
                    "replay WAL could not roll back a failed append; refusing new nonces".into(),
                ));
            }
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
                if wal.file.set_len(start).is_err() {
                    wal.broken = true;
                }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{generate_nonce, unix_now};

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

    // Window edges are inclusive on both sides and extreme values never wrap.
    #[test]
    fn timestamp_window_boundaries_are_exact() {
        let guard = ReplayGuard::new(300, 10);
        assert!(guard.timestamp_is_fresh(1_300, 1_000));
        assert!(guard.timestamp_is_fresh(700, 1_000));
        assert!(!guard.timestamp_is_fresh(1_301, 1_000));
        assert!(!guard.timestamp_is_fresh(699, 1_000));
        assert!(!guard.timestamp_is_fresh(u64::MAX, 0));
        assert!(!guard.timestamp_is_fresh(0, u64::MAX));
        assert!(guard.timestamp_is_fresh(u64::MAX, u64::MAX));
    }

    // Rollover: a nonce accepted at `now` with timestamp `now + window` stays
    // timestamp-fresh through `now + 2 * window` inclusive. It must still be
    // remembered at that exact second, even when a sweep runs then.
    #[test]
    fn nonce_outlives_its_last_fresh_second() {
        let window = 300;
        let guard = ReplayGuard::new(window, 1);
        let replayed = [1u8; NONCE_LEN];
        let accepted_at = 1_000;
        let signed_ts = accepted_at + window;
        guard.record_nonce(replayed, accepted_at).unwrap();

        let last_fresh = accepted_at + 2 * window;
        assert!(guard.timestamp_is_fresh(signed_ts, last_fresh));
        // A full cache forces a sweep at exactly the last fresh second.
        assert_eq!(
            guard.record_nonce([2u8; NONCE_LEN], last_fresh),
            Err(ReplayError::CacheExhausted)
        );
        assert_eq!(
            guard.record_nonce(replayed, last_fresh),
            Err(ReplayError::DuplicateNonce)
        );

        // One second later the timestamp is stale, so forgetting is safe.
        assert!(!guard.timestamp_is_fresh(signed_ts, last_fresh + 1));
        guard
            .record_nonce([2u8; NONCE_LEN], last_fresh + 1)
            .unwrap();
    }

    // A WAL whose failed append could not be rolled back refuses new nonces.
    #[test]
    fn broken_wal_refuses_new_nonces() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay.jsonl");
        let guard = ReplayGuard::open(300, 10, Some(&path)).unwrap();
        guard.record_nonce([1u8; NONCE_LEN], 1_000).unwrap();
        guard.state.lock().unwrap().wal.as_mut().unwrap().broken = true;
        assert!(matches!(
            guard.record_nonce([2u8; NONCE_LEN], 1_000),
            Err(ReplayError::Persistence(_))
        ));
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
            guard.record_nonce(nonce, unix_now().unwrap()).unwrap();
        }
        assert!(path.exists());
        let reopened = ReplayGuard::open(300, 100, Some(&path)).unwrap();
        assert_eq!(
            reopened.record_nonce(nonce, unix_now().unwrap()),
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
        reopened.record_nonce(nonce, unix_now().unwrap()).unwrap();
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
        let now = unix_now().unwrap();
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
        let now = unix_now().unwrap();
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
        let base = unix_now().unwrap();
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
            reopened.record_nonce([5u8; NONCE_LEN], unix_now().unwrap()),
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
    fn persistent_concurrent_records_are_all_durable_and_unique() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay.jsonl");
        let guard = std::sync::Arc::new(ReplayGuard::open(60, 10_000, Some(&path)).unwrap());
        let now = unix_now().unwrap();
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
