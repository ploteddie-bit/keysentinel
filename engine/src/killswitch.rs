//! The kill switch.
//!
//! When the slow layer reaches an escalating verdict it fires the switch. The
//! fast layer then denies every subsequent request, in-flight tunnels are torn
//! down, and (in cell mode) the supervised process is terminated. The switch is
//! one-way: once a session is judged hostile it stays killed.

use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::Notify;

#[derive(Debug, Default)]
pub struct KillSwitch {
    killed: AtomicBool,
    notify: Notify,
}

impl KillSwitch {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fire the switch. Returns `true` the first time, `false` if already fired.
    pub fn fire(&self) -> bool {
        let first = !self.killed.swap(true, Ordering::SeqCst);
        if first {
            // Wake every tunnel and the cell supervisor.
            self.notify.notify_waiters();
        }
        first
    }

    pub fn is_killed(&self) -> bool {
        self.killed.load(Ordering::SeqCst)
    }

    /// Resolves as soon as the switch fires (now or in the future).
    pub async fn wait(&self) {
        if self.is_killed() {
            return;
        }
        let waiter = self.notify.notified();
        // Re-check after arming the waiter to avoid missing a concurrent fire.
        if self.is_killed() {
            return;
        }
        waiter.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn fires_once_and_wakes_waiters() {
        let ks = Arc::new(KillSwitch::new());
        assert!(!ks.is_killed());
        let ks2 = ks.clone();
        let h = tokio::spawn(async move { ks2.wait().await });
        // Give the waiter a moment to arm.
        tokio::task::yield_now().await;
        assert!(ks.fire());
        assert!(!ks.fire());
        assert!(ks.is_killed());
        h.await.unwrap();
    }

    #[tokio::test]
    async fn wait_returns_immediately_if_already_killed() {
        let ks = KillSwitch::new();
        ks.fire();
        ks.wait().await; // must not hang
    }
}
