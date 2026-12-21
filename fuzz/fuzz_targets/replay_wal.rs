//! Replay WAL recovery: arbitrary bytes as the state file.
//!
//! Oracles: no panic; an accepted file yields at most `max_entries` nonces;
//! the file rewritten at startup is accepted again, with the same nonces
//! (fewer only if one expired as the clock moved) and a high-water mark that
//! did not go down and covers the clock at each open.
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

    // Read before each open: the guard's mark must cover a clock reading
    // taken earlier. Reading after an open races a second boundary.
    let before_first = unix_now().unwrap();
    let first = match ReplayGuard::open(300, MAX, Some(&path)) {
        Ok(guard) => guard,
        Err(ReplayError::Persistence(_)) => return,
        Err(other) => panic!("unexpected load error {other:?}"),
    };
    assert!(first.len() <= MAX);
    let (len, high_water) = (first.len(), first.high_water());
    assert!(high_water >= before_first);
    drop(first);

    let before_second = unix_now().unwrap();
    let second = ReplayGuard::open(300, MAX, Some(&path)).expect("rewritten state rejected");
    // A record may expire between the opens, but only if the clock moved.
    assert!(second.len() <= len, "restart added nonces");
    assert!(
        second.len() == len || unix_now().unwrap() > before_first,
        "restart dropped nonces with the clock unchanged"
    );
    assert!(
        second.high_water() >= high_water,
        "high-water mark went down"
    );
    assert!(second.high_water() >= before_second);
});
