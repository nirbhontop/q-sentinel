//! Bounded in-memory replay protection.
//!
//! The cache keys transcripts by identity and nonce. Entries expire after a
//! policy-defined window and the map has a hard ceiling, so adversarial input
//! cannot grow memory without bound.

use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayVerdict {
    Fresh,
    Replay,
}

#[derive(Debug, Clone)]
pub struct ReplayCache {
    window_secs: i64,
    max_entries: usize,
    seen: HashMap<String, i64>,
}

impl ReplayCache {
    pub fn new(window_secs: i64) -> Self {
        Self {
            window_secs: window_secs.max(1),
            max_entries: 100_000,
            seen: HashMap::new(),
        }
    }

    pub fn with_limits(window_secs: i64, max_entries: usize) -> Self {
        Self {
            window_secs: window_secs.max(1),
            max_entries: max_entries.max(1),
            seen: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    pub fn prune(&mut self, now_unix: i64) {
        let window = self.window_secs;
        self.seen
            .retain(|_, inserted| now_unix.saturating_sub(*inserted) <= window);
    }

    /// Check and record a replay key. Returns `Replay` if already observed
    /// inside the window.
    pub fn check_and_insert(&mut self, key: &str, now_unix: i64) -> ReplayVerdict {
        self.prune(now_unix);
        if let Some(previous) = self.seen.get(key) {
            if now_unix.saturating_sub(*previous) <= self.window_secs {
                return ReplayVerdict::Replay;
            }
        }
        if self.seen.len() >= self.max_entries {
            if let Some(oldest) = self
                .seen
                .iter()
                .min_by_key(|(_, inserted)| **inserted)
                .map(|(k, _)| k.clone())
            {
                self.seen.remove(&oldest);
            }
        }
        self.seen.insert(key.to_string(), now_unix);
        ReplayVerdict::Fresh
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_is_rejected_inside_window() {
        let mut cache = ReplayCache::new(300);
        assert_eq!(cache.check_and_insert("a", 1000), ReplayVerdict::Fresh);
        assert_eq!(cache.check_and_insert("a", 1001), ReplayVerdict::Replay);
        assert_eq!(cache.check_and_insert("b", 1002), ReplayVerdict::Fresh);
    }

    #[test]
    fn entry_is_fresh_after_window() {
        let mut cache = ReplayCache::new(10);
        assert_eq!(cache.check_and_insert("a", 1000), ReplayVerdict::Fresh);
        assert_eq!(cache.check_and_insert("a", 1011), ReplayVerdict::Fresh);
    }

    #[test]
    fn cache_is_bounded() {
        let mut cache = ReplayCache::with_limits(1000, 4);
        for i in 0..10 {
            cache.check_and_insert(&format!("k{i}"), i);
        }
        assert!(cache.len() <= 4);
    }
}
