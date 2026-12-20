//! Startup load of the replay WAL. Every malformed, blank or oversized record
//! is a startup error (fail closed). Memory is bounded twice: by
//! `MAX_RECORD_BYTES` per line and by `max_entries` live records, checked as
//! records are read rather than after the whole file is in memory.

use std::collections::HashMap;
use std::path::Path;

use super::{Entry, HighWaterMark, PersistedNonce, ReplayError};
use crate::bounded_io::read_line_bounded;
use crate::crypto::NONCE_LEN;

/// A record is `{"nonce":"<32 hex>","expires_at_unix":<u64>,
/// "timestamp_unix":<u64>,"accepted_at_unix":<u64>}`, about 130 bytes; a
/// compacted file starts with `{"high_water_unix":<u64>}`. Anything far
/// larger is not a line this crate wrote.
pub(super) const MAX_RECORD_BYTES: usize = 1024;

pub(super) struct Loaded {
    pub(super) seen: HashMap<[u8; NONCE_LEN], Entry>,
    /// Largest clock reading found: the high-water line and every record's
    /// `accepted_at_unix`, expired records included.
    pub(super) high_water: u64,
}

/// The expiry a record needs under the *current* window. A record written
/// under a smaller window has a shorter stored expiry than its signed
/// timestamp now needs. A record from 0.4.3 or older has no timestamp; its
/// timestamp is below its stored expiry, so `stored + window` is enough.
fn expiry_for_window(record: &PersistedNonce, window_secs: u64) -> u64 {
    match record.timestamp_unix {
        Some(timestamp) => record
            .expires_at_unix
            .max(timestamp.saturating_add(window_secs).saturating_add(1)),
        None => record.expires_at_unix.saturating_add(window_secs),
    }
}

/// Read every line, keep records live at `now` under `window_secs`, merge
/// duplicates to the latest expiry, and recover the high-water mark.
pub(super) fn load_live_records(
    path: &Path,
    now: u64,
    window_secs: u64,
    max_entries: usize,
) -> Result<Loaded, ReplayError> {
    let mut seen: HashMap<[u8; NONCE_LEN], Entry> = HashMap::new();
    let mut high_water = 0u64;
    if !path.exists() {
        return Ok(Loaded { seen, high_water });
    }
    let mut reader = std::io::BufReader::new(std::fs::File::open(path)?);
    let mut line = Vec::new();
    let mut number = 0usize;
    loop {
        number += 1;
        let more =
            read_line_bounded(&mut reader, &mut line, MAX_RECORD_BYTES).map_err(|error| {
                ReplayError::Persistence(format!("replay state line {number}: {error}"))
            })?;
        if !more {
            break;
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            return Err(ReplayError::Persistence(format!(
                "blank line in replay state at line {number}"
            )));
        }
        let record: PersistedNonce = match serde_json::from_slice(&line) {
            Ok(record) => record,
            Err(error) => match serde_json::from_slice::<HighWaterMark>(&line) {
                Ok(mark) => {
                    high_water = high_water.max(mark.high_water_unix);
                    continue;
                }
                Err(_) => {
                    return Err(ReplayError::Persistence(format!(
                        "malformed replay state at line {number}: {error}"
                    )))
                }
            },
        };
        if let Some(accepted_at) = record.accepted_at_unix {
            high_water = high_water.max(accepted_at);
        }
        let bytes = hex::decode(&record.nonce).map_err(|_| {
            ReplayError::Persistence(format!("invalid nonce in replay state at line {number}"))
        })?;
        let nonce: [u8; NONCE_LEN] = bytes.try_into().map_err(|_| {
            ReplayError::Persistence(format!(
                "wrong nonce length in replay state at line {number}"
            ))
        })?;
        let expires_at = expiry_for_window(&record, window_secs);
        if expires_at > now {
            let entry = Entry {
                expires_at,
                timestamp: record.timestamp_unix,
                accepted_at: record.accepted_at_unix,
            };
            seen.entry(nonce)
                .and_modify(|existing| {
                    if entry.expires_at > existing.expires_at {
                        *existing = entry;
                    }
                })
                .or_insert(entry);
            if seen.len() > max_entries {
                return Err(ReplayError::Persistence(format!(
                    "replay state holds more than {max_entries} live entries, exceeding max_replay_entries {max_entries}"
                )));
            }
        }
    }
    Ok(Loaded { seen, high_water })
}
