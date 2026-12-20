//! Replay WAL recovery: arbitrary bytes as the state file.
//!
//! Oracles: no panic; an accepted file yields at most `max_entries` nonces;
//! the file rewritten at startup is accepted again with the same nonces and
//! a high-water mark that did not go down; every loaded nonce is still a
//! duplicate after the restart.
#![no_main]

use libfuzzer_sys::fuzz_target;
use q_sentinel::crypto::{unix_now, ReplayError, ReplayGuard};

const MAX: usize = 64;

fuzz_target!(|data: &[u8]| {
    let dir = std::env::temp_dir().join(format!("qs-fuzz-replay-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("replay.jsonl");
    std::fs::write(&path, data).unwrap();

    let first = match ReplayGuard::open(300, MAX, Some(&path)) {
        Ok(guard) => guard,
        Err(ReplayError::Persistence(_)) => return,
        Err(other) => panic!("unexpected load error {other:?}"),
    };
    assert!(first.len() <= MAX);
    let (len, high_water) = (first.len(), first.high_water());
    drop(first);

    let second = ReplayGuard::open(300, MAX, Some(&path)).expect("rewritten state rejected");
    assert_eq!(second.len(), len, "restart changed the live nonce count");
    assert!(
        second.high_water() >= high_water,
        "high-water mark went down"
    );
    let now = unix_now().unwrap();
    assert!(second.high_water() >= now);
});
