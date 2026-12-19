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

// One oversized line in the WAL is a startup error, not an unbounded read.
#[test]
fn oversized_replay_record_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("replay.jsonl");
    std::fs::write(
        &path,
        format!("{}\n", "x".repeat(super::load::MAX_RECORD_BYTES + 1)),
    )
    .unwrap();
    assert!(matches!(
        ReplayGuard::open(300, 10, Some(&path)),
        Err(ReplayError::Persistence(_))
    ));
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

// A torn first append (no complete record yet) truncates the file to empty.
#[test]
fn lone_torn_record_truncates_to_empty() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("replay.jsonl");
    std::fs::write(&path, "{\"nonce\":\"0").unwrap();
    let guard = ReplayGuard::open(300, 10, Some(&path)).unwrap();
    assert!(guard.is_empty());
    assert_eq!(std::fs::read(&path).unwrap(), b"");
}

// An unterminated tail longer than any record cannot be a torn append. It is
// refused and left on disk, not silently cut off. Only the tail is read.
#[test]
fn overlong_unterminated_tail_fails_closed_without_truncating() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("replay.jsonl");
    let now = unix_now().unwrap();
    let complete = PersistedNonce {
        nonce: hex::encode([1u8; NONCE_LEN]),
        expires_at_unix: now + 10_000,
    };
    let mut text = serde_json::to_string(&complete).unwrap();
    text.push('\n');
    text.push_str(&"x".repeat(super::load::MAX_RECORD_BYTES + 1));
    std::fs::write(&path, &text).unwrap();
    assert!(matches!(
        ReplayGuard::open(300, 10, Some(&path)),
        Err(ReplayError::Persistence(_))
    ));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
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
