//! Startup load of the replay WAL. Every malformed, blank or oversized record
//! is a startup error (fail closed). Memory is bounded twice: by
//! `MAX_RECORD_BYTES` per line and by `max_entries` live records, checked as
//! records are read rather than after the whole file is in memory.

use std::collections::HashMap;
use std::path::Path;

use super::{PersistedNonce, ReplayError};
use crate::bounded_io::read_line_bounded;
use crate::crypto::NONCE_LEN;

/// A record is `{"nonce":"<32 hex>","expires_at_unix":<u64>}`, about 70
/// bytes. Anything far larger is not a record this crate wrote.
pub(super) const MAX_RECORD_BYTES: usize = 1024;

/// Read every record, keep those with `expires_at_unix > now`, and merge
/// duplicates to the latest expiry.
pub(super) fn load_live_records(
    path: &Path,
    now: u64,
    max_entries: usize,
) -> Result<HashMap<[u8; NONCE_LEN], u64>, ReplayError> {
    let mut seen = HashMap::new();
    if !path.exists() {
        return Ok(seen);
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
        let record: PersistedNonce = serde_json::from_slice(&line).map_err(|error| {
            ReplayError::Persistence(format!("malformed replay state at line {number}: {error}"))
        })?;
        let bytes = hex::decode(&record.nonce).map_err(|_| {
            ReplayError::Persistence(format!("invalid nonce in replay state at line {number}"))
        })?;
        let nonce: [u8; NONCE_LEN] = bytes.try_into().map_err(|_| {
            ReplayError::Persistence(format!(
                "wrong nonce length in replay state at line {number}"
            ))
        })?;
        if record.expires_at_unix > now {
            seen.entry(nonce)
                .and_modify(|expires: &mut u64| *expires = (*expires).max(record.expires_at_unix))
                .or_insert(record.expires_at_unix);
            if seen.len() > max_entries {
                return Err(ReplayError::Persistence(format!(
                    "replay state holds more than {max_entries} live entries, exceeding max_replay_entries {max_entries}"
                )));
            }
        }
    }
    Ok(seen)
}
