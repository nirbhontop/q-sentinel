use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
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

/// One WAL line for an accepted nonce. `timestamp_unix` (the signed request
/// time) and `accepted_at_unix` (the proxy clock at acceptance) were added
/// after 0.4.3; records without them are still read (see `load.rs`).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedNonce {
    nonce: String,
    expires_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    timestamp_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    accepted_at_unix: Option<u64>,
}

/// First line of a compacted WAL: the highest clock reading any sweep may
/// have used. Kept so a restart cannot forget it when every record expired.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HighWaterMark {
    high_water_unix: u64,
}

/// What the guard remembers about one accepted nonce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    expires_at: u64,
    /// Signed request timestamp; `None` only for records from 0.4.3 or older.
    timestamp: Option<u64>,
    accepted_at: Option<u64>,
}

/// How many accepted nonces may pass between background expiry sweeps.
mod load;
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
    seen: HashMap<[u8; NONCE_LEN], Entry>,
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
/// through `now + 2 * window` inclusive. On load the expiry is recomputed for
/// the current window from the persisted signed timestamp, so a larger window
/// after a restart cannot outlive the stored expiry.
///
/// **Clock high-water mark.** A sweep at clock reading `p` forgets nonces
/// whose signed timestamp is older than `p - window`. If the clock jumped
/// forward to `p` and came back, those timestamps would be fresh again with
/// their nonces gone. So the guard keeps `high_water`, the largest clock
/// reading it has used (persisted in the WAL), and treats any timestamp older
/// than `high_water - window` as stale.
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
    /// Largest clock reading used for acceptance or a sweep. See above.
    high_water: AtomicU64,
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
            high_water: AtomicU64::new(0),
        }
    }

    /// Open a guard, optionally restoring from a JSONL state file. A malformed
    /// or oversized state file is a startup error: fail closed.
    pub fn open(
        window_secs: u64,
        max_entries: usize,
        state_path: Option<&Path>,
    ) -> Result<Self, ReplayError> {
        let now = || unix_now().map_err(|error| ReplayError::Persistence(error.to_string()));
        Self::open_at(window_secs, max_entries, state_path, now)
    }

    /// `open` with the clock injected, so tests can restart "at" a time.
    pub(crate) fn open_at(
        window_secs: u64,
        max_entries: usize,
        state_path: Option<&Path>,
        clock: impl FnOnce() -> Result<u64, ReplayError>,
    ) -> Result<Self, ReplayError> {
        let window_secs = window_secs.max(1);
        let max_entries = max_entries.max(1);
        let mut seen = HashMap::new();
        let mut wal = None;
        let mut high_water = 0;

        if let Some(path) = state_path {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            let lock = acquire_state_lock(path)?;
            drop_incomplete_trailing_record(path)?;
            let now = clock()?;
            let loaded = load::load_live_records(path, now, window_secs, max_entries)?;
            seen = loaded.seen;
            // The load itself is a sweep at `now`.
            high_water = loaded.high_water.max(now);
            rewrite_state(path, &seen, high_water)?;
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
            high_water: AtomicU64::new(high_water),
        })
    }

    pub fn window_secs(&self) -> u64 {
        self.window_secs
    }

    /// Cheapest check first: is the timestamp inside the allowed window, and
    /// not older than `high_water - window` (see the type docs)?
    pub fn timestamp_is_fresh(&self, timestamp: u64, now: u64) -> bool {
        now.abs_diff(timestamp) <= self.window_secs
            && timestamp.saturating_add(self.window_secs) >= self.high_water()
    }

    /// Largest clock reading this guard has used, restored from the WAL.
    pub fn high_water(&self) -> u64 {
        self.high_water.load(Ordering::Acquire)
    }

    /// `Some(seconds)` when `now` is behind the high-water mark by more than
    /// the window: the clock went back, and no current request can be fresh.
    pub fn clock_behind(&self, now: u64) -> Option<u64> {
        let high_water = self.high_water();
        (now.saturating_add(self.window_secs) < high_water).then(|| high_water - now)
    }

    /// Record a nonce after signature verification. `timestamp` is the
    /// signed request time, persisted so a restart can recompute the expiry.
    /// The nonce is persisted and fsynced before it becomes accepted in
    /// memory; on a persistence error the request fails closed.
    pub fn record_nonce(
        &self,
        nonce: [u8; NONCE_LEN],
        timestamp: u64,
        now: u64,
    ) -> Result<(), ReplayError> {
        let mut state = self.state.lock().map_err(|_| ReplayError::Poisoned)?;
        // Raised before any sweep below can use `now`.
        self.high_water.fetch_max(now, Ordering::AcqRel);

        if state.seen.contains_key(&nonce) {
            return Err(ReplayError::DuplicateNonce);
        }
        if state.seen.len() >= self.max_entries || state.since_prune >= PRUNE_INTERVAL {
            state.seen.retain(|_, entry| entry.expires_at > now);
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
                timestamp_unix: Some(timestamp),
                accepted_at_unix: Some(now),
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
        state.seen.insert(
            nonce,
            Entry {
                expires_at,
                timestamp: Some(timestamp),
                accepted_at: Some(now),
            },
        );
        state.since_prune = state.since_prune.saturating_add(1);

        let ReplayState { seen, wal, .. } = &mut *state;
        if let Some(wal) = wal.as_mut() {
            if wal.lines > self.max_entries.saturating_mul(2) {
                // The rewrite fsyncs the compacted file, which already
                // contains every entry written so far.
                rewrite_state(&wal.path, seen, self.high_water())?;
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
mod tests;
