//! Per-session aggregate state.
//!
//! A KeySentinel proxy instance protects exactly one cell, so a process is one
//! session. These counters give the slow layer the context it needs to reason
//! about a *sequence* of calls (distinct destinations, cumulative volume,
//! out-of-contract count) rather than a single request in isolation.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

#[derive(Debug)]
pub struct SessionState {
    pub session_id: u64,
    seq: AtomicU64,
    request_bytes: AtomicU64,
    off_contract: AtomicU64,
    hosts: Mutex<HashSet<String>>,
}

impl SessionState {
    pub fn new(session_id: u64) -> Self {
        Self {
            session_id,
            seq: AtomicU64::new(0),
            request_bytes: AtomicU64::new(0),
            off_contract: AtomicU64::new(0),
            hosts: Mutex::new(HashSet::new()),
        }
    }

    pub fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }

    pub fn add_request_bytes(&self, n: u64) -> u64 {
        self.request_bytes.fetch_add(n, Ordering::Relaxed) + n
    }

    pub fn request_bytes(&self) -> u64 {
        self.request_bytes.load(Ordering::Relaxed)
    }

    pub fn note_off_contract(&self) -> u64 {
        self.off_contract.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn off_contract(&self) -> u64 {
        self.off_contract.load(Ordering::Relaxed)
    }

    /// Record a destination host. Returns `(is_new, distinct_count)`.
    pub fn observe_host(&self, host: &str) -> (bool, usize) {
        let mut g = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
        let is_new = g.insert(host.to_ascii_lowercase());
        (is_new, g.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_distinct_hosts_and_bytes() {
        let s = SessionState::new(42);
        assert_eq!(s.session_id, 42);
        let (new1, n1) = s.observe_host("a.com");
        assert!(new1 && n1 == 1);
        let (new2, n2) = s.observe_host("A.com");
        assert!(!new2 && n2 == 1);
        let (new3, n3) = s.observe_host("b.com");
        assert!(new3 && n3 == 2);
        assert_eq!(s.add_request_bytes(100), 100);
        assert_eq!(s.add_request_bytes(50), 150);
    }
}
