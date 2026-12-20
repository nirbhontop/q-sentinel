//! Audit hash-chain verification: arbitrary bytes as the log.
//!
//! Oracles: no panic; a log `verify_chain` accepts can be opened and appended
//! to, and the result verifies with exactly one more entry. A log it rejects
//! is also refused by `AuditLog::open` (startup fails closed).
#![no_main]

use libfuzzer_sys::fuzz_target;
use q_sentinel::audit::{verify_chain, AuditLog};

fuzz_target!(|data: &[u8]| {
    let dir = std::env::temp_dir().join(format!("qs-fuzz-audit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("audit.jsonl");
    std::fs::write(&path, data).unwrap();

    match verify_chain(&path) {
        Ok(report) => {
            let log = AuditLog::open(&path).expect("verified log refused at open");
            log.record("fuzz", "append")
                .expect("append to verified log failed");
            drop(log);
            let after = verify_chain(&path).expect("appended log no longer verifies");
            assert_eq!(after.entries, report.entries + 1);
        }
        Err(_) => {
            if !data.is_empty() {
                assert!(AuditLog::open(&path).is_err(), "rejected log opened");
            }
        }
    }
});
