use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use fs2::FileExt;
use rand::rngs::OsRng;
use rand::RngCore;

use crate::crypto::NONCE_LEN;

use super::*;

fn state_lock_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "replay".to_string());
    path.with_file_name(format!(".{name}.lock"))
}
pub(super) fn acquire_state_lock(path: &Path) -> Result<std::fs::File, ReplayError> {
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
///
/// Only the tail is read: at most one record plus its newline. A torn append
/// is never longer than one record, so a fragment that is longer is not a
/// torn append. It is refused (fail closed) instead of being silently dropped.
pub(super) fn drop_incomplete_trailing_record(path: &Path) -> Result<(), ReplayError> {
    use std::io::{Read, Seek, SeekFrom};

    if !path.exists() {
        return Ok(());
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)?;
    let len = file.metadata()?.len();
    if len == 0 {
        return Ok(());
    }
    let window = len.min(super::load::MAX_RECORD_BYTES as u64 + 1);
    file.seek(SeekFrom::Start(len - window))?;
    let mut tail = Vec::with_capacity(window as usize);
    (&mut file).take(window).read_to_end(&mut tail)?;
    if tail.last() == Some(&b'\n') {
        return Ok(());
    }
    let complete_len = match tail.iter().rposition(|byte| *byte == b'\n') {
        Some(index) => len - window + index as u64 + 1,
        None if window == len => 0,
        None => {
            return Err(ReplayError::Persistence(format!(
                "replay state ends with an unterminated fragment longer than {} bytes; \
                 not a torn append, refusing to truncate",
                super::load::MAX_RECORD_BYTES
            )))
        }
    };
    eprintln!(
        "q-sentinel: truncating {} bytes of incomplete trailing replay state",
        len - complete_len
    );
    file.set_len(complete_len)?;
    file.sync_all()?;
    Ok(())
}

pub(super) fn rewrite_state(
    path: &Path,
    seen: &HashMap<[u8; NONCE_LEN], Entry>,
    high_water: u64,
) -> Result<(), ReplayError> {
    let tmp = state_temp_path(path);
    {
        let file = std::fs::File::create_new(&tmp)?;
        let mut writer = std::io::BufWriter::new(file);
        let mark = serde_json::to_string(&HighWaterMark {
            high_water_unix: high_water,
        })
        .map_err(|error| {
            ReplayError::Persistence(format!("could not encode high-water mark: {error}"))
        })?;
        writer.write_all(mark.as_bytes())?;
        writer.write_all(b"\n")?;
        for (nonce, entry) in seen {
            let record = PersistedNonce {
                nonce: hex::encode(nonce),
                expires_at_unix: entry.expires_at,
                timestamp_unix: entry.timestamp,
                accepted_at_unix: entry.accepted_at,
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
    // Appends after a compaction go to the new file; without this sync a
    // power failure can restore the old name and lose them.
    crate::durable::sync_parent_dir(path)?;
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
