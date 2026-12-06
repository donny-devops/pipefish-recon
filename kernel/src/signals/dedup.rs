//! Deduplication window for RECON-A1.
//!
//! Per SOUL.md, A1 de-duplicates signals against a 30-day rolling window on
//! the `dedupe_key`. Ingestion-time based: a key is "seen" the moment it is
//! accepted and expires after the window elapses.

use std::collections::HashMap;
use std::time::{Duration, Instant};

pub const DEFAULT_WINDOW: Duration = Duration::from_secs(30 * 24 * 60 * 60);
pub const DEFAULT_MAX_ENTRIES: usize = 10_000;

#[derive(Debug)]
pub struct DedupWindow {
    window: Duration,
    max_entries: usize,
    seen: HashMap<String, Instant>,
}

impl DedupWindow {
    pub fn new(window: Duration) -> Self {
        Self {
            window,
            max_entries: DEFAULT_MAX_ENTRIES,
            seen: HashMap::new(),
        }
    }

    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries;
        self
    }

    /// Returns true if `key` has not been ingested within the rolling window.
    /// Accepting a key records it (evicting the oldest entries past capacity).
    pub fn is_new(&mut self, key: &str) -> bool {
        self.prune();
        if self.seen.contains_key(key) {
            return false;
        }
        if self.seen.len() >= self.max_entries {
            self.evict_oldest();
        }
        self.seen.insert(key.to_string(), Instant::now());
        true
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    fn prune(&mut self) {
        let cutoff = match Instant::now().checked_sub(self.window) {
            Some(cutoff) => cutoff,
            None => return,
        };
        self.seen.retain(|_, first_seen| *first_seen >= cutoff);
    }

    fn evict_oldest(&mut self) {
        let oldest = self
            .seen
            .iter()
            .min_by_key(|(_, t)| *t)
            .map(|(k, _)| k.clone());
        if let Some(k) = oldest {
            self.seen.remove(&k);
        }
    }
}

impl Default for DedupWindow {
    fn default() -> Self {
        Self::new(DEFAULT_WINDOW)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_key_is_not_new() {
        let mut w = DedupWindow::new(DEFAULT_WINDOW);
        assert!(w.is_new("nvd:cve-1"));
        assert!(!w.is_new("nvd:cve-1"));
        assert!(w.is_new("nvd:cve-2"));
        assert_eq!(w.len(), 2);
    }

    #[test]
    fn capacity_evicts_oldest() {
        let mut w = DedupWindow::new(DEFAULT_WINDOW).with_max_entries(2);
        assert!(w.is_new("k1"));
        std::thread::sleep(Duration::from_millis(5));
        assert!(w.is_new("k2"));
        std::thread::sleep(Duration::from_millis(5));
        // Third insert evicts the oldest (k1); k1 becomes new again.
        assert!(w.is_new("k3"));
        assert_eq!(w.len(), 2);
        assert!(w.is_new("k1"));
    }

    #[test]
    fn window_expiry_readmits_keys() {
        let mut w = DedupWindow::new(Duration::from_millis(20));
        assert!(w.is_new("k"));
        assert!(!w.is_new("k"));
        std::thread::sleep(Duration::from_millis(30));
        assert!(w.is_new("k"));
    }
}
