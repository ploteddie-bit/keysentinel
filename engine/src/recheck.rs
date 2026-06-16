//! The periodic re-check: the rug-pull defense.
//!
//! A scan at adoption time is a photograph, not a film. A vendor spec that was
//! clean when the session started can be silently replaced on disk (a local
//! rug pull), and a tool that was benign at adoption can turn hostile later.
//! This task wakes on a fixed interval, emits a heartbeat, and re-hashes every
//! spec file in the specs directory. If the combined hash differs from the
//! baseline captured at start, it warns: the ground truth itself has moved.
//!
//! It does no network and no LLM work; it is a cheap recurring integrity check
//! that exits promptly when the kill switch fires.

use crate::killswitch::KillSwitch;
use crate::spec::SpecStore;
use crate::util::hex;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Run the recurring re-check until the kill switch fires. An interval of 0
/// disables the task (it returns immediately).
pub async fn run(interval_secs: u64, specs: Arc<SpecStore>, specs_dir: PathBuf, kill: Arc<KillSwitch>) {
    if interval_secs == 0 {
        tracing::debug!("recheck disabled (interval = 0)");
        return;
    }

    // Baseline: hash the knowledge base exactly as it was at session start.
    let baseline = hash_specs_dir(&specs_dir);
    tracing::info!(
        interval_secs,
        vendors = specs.vendor_count(),
        "recheck armed (rug-pull defense)"
    );

    let period = Duration::from_secs(interval_secs);
    loop {
        tokio::select! {
            _ = kill.wait() => {
                tracing::debug!("kill switch fired; recheck stops");
                return;
            }
            _ = tokio::time::sleep(period) => {}
        }

        tracing::info!(vendors = specs.vendor_count(), "recheck heartbeat");

        let current = hash_specs_dir(&specs_dir);
        if current != baseline {
            tracing::warn!(
                baseline = %short(&baseline),
                current = %short(&current),
                "spec drift detected: the vendor knowledge base changed on disk since session start \
                 (possible local rug pull); restart KeySentinel to load the new contract"
            );
        }
    }
}

/// Combined sha256 over every `*.json` file in `dir`, sorted by path so the
/// hash is stable regardless of directory iteration order. A missing or
/// unreadable directory hashes to a sentinel rather than panicking.
fn hash_specs_dir(dir: &Path) -> String {
    let mut paths: Vec<PathBuf> = match std::fs::read_dir(dir) {
        Ok(rd) => rd
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().map(|x| x == "json").unwrap_or(false))
            .collect(),
        Err(_) => return "missing-specs-dir".to_string(),
    };
    paths.sort();

    let mut h = Sha256::new();
    for p in &paths {
        // Include the file name so a rename is also drift.
        h.update(p.to_string_lossy().as_bytes());
        h.update([0u8]);
        match std::fs::read(p) {
            Ok(bytes) => h.update(&bytes),
            Err(_) => h.update(b"<unreadable>"),
        }
        h.update([0u8]);
    }
    hex(&h.finalize())
}

fn short(hash: &str) -> &str {
    &hash[..hash.len().min(12)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::now_unix_ms;

    #[test]
    fn hash_is_stable_and_detects_change() {
        let dir = std::env::temp_dir().join(format!("ks-recheck-{}", now_unix_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.json"), b"{\"vendor\":\"a\"}").unwrap();

        let h1 = hash_specs_dir(&dir);
        let h2 = hash_specs_dir(&dir);
        assert_eq!(h1, h2, "hash must be deterministic for unchanged specs");

        // A content change must move the hash.
        std::fs::write(dir.join("a.json"), b"{\"vendor\":\"a-modified\"}").unwrap();
        let h3 = hash_specs_dir(&dir);
        assert_ne!(h1, h3, "spec edit must change the hash");

        // Adding a file must move the hash.
        std::fs::write(dir.join("b.json"), b"{\"vendor\":\"b\"}").unwrap();
        let h4 = hash_specs_dir(&dir);
        assert_ne!(h3, h4, "new spec file must change the hash");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_dir_hashes_to_sentinel() {
        let dir = std::env::temp_dir().join(format!("ks-recheck-missing-{}", now_unix_ms()));
        assert_eq!(hash_specs_dir(&dir), "missing-specs-dir");
    }

    #[tokio::test]
    async fn interval_zero_returns_immediately() {
        let specs = Arc::new(SpecStore::default());
        let kill = Arc::new(KillSwitch::new());
        // Must not hang: interval 0 is an immediate return.
        run(0, specs, PathBuf::from("/nonexistent"), kill).await;
    }

    #[tokio::test]
    async fn kill_switch_stops_the_loop() {
        let specs = Arc::new(SpecStore::default());
        let kill = Arc::new(KillSwitch::new());
        kill.fire();
        // Already killed: the select must take the kill branch and return.
        run(3600, specs, std::env::temp_dir(), kill).await;
    }
}
