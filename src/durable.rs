//! Directory fsync. A file's data can be synced and still be lost if the
//! directory entry naming it is not: after a power failure the name may point
//! at the old file (rename) or at nothing (new file). Replay compaction and a
//! new audit log sync the parent directory before anything is acknowledged.
//!
//! Unix only. Windows offers no portable directory sync from safe Rust; NTFS
//! journals metadata, but a rename is not guaranteed durable before the next
//! flush. This is recorded in `docs/SECURITY-FINDINGS.md` (F44, N11).

use std::path::Path;

/// Sync the directory that holds `path`.
pub(crate) fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        std::fs::File::open(parent)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syncs_an_existing_parent_and_fails_closed_on_a_missing_one() {
        let dir = tempfile::tempdir().unwrap();
        sync_parent_dir(&dir.path().join("state.jsonl")).unwrap();
        sync_parent_dir(Path::new("relative.jsonl")).unwrap();
        let missing = dir.path().join("gone").join("state.jsonl");
        if cfg!(unix) {
            assert!(sync_parent_dir(&missing).is_err());
        } else {
            sync_parent_dir(&missing).unwrap();
        }
    }
}
