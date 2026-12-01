//! Incident reports.
//!
//! Written outside the cell so they survive teardown. Two hard rules: the
//! injected credential never appears here (we record metadata only, never
//! headers or bodies), and the request fingerprint is a hash, not content.

use crate::model::{JudgeVerdict, Protocol, Transaction};
use crate::redact::Redactor;
use crate::util::{hex, now_rfc3339, now_unix_ms};
use anyhow::{Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// What the boundary did about the incident.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Fast layer dropped the request in the hot path.
    Blocked,
    /// Slow layer fired the kill switch.
    Killed,
    /// Recorded as anomalous but allowed to proceed (observe mode or
    /// below the escalation floor).
    Flagged,
}

#[derive(Debug, Clone, Serialize)]
pub struct IncidentReport {
    pub id: String,
    pub timestamp: String,
    pub unix_ms: u128,
    pub session_id: u64,
    pub action: Action,
    pub protocol: Protocol,
    pub destination: String,
    pub method: String,
    pub path: String,
    pub trigger: String,
    pub request_bytes: usize,
    pub response_bytes: usize,
    /// sha256 of `METHOD host:port/path` — identifies the call without
    /// revealing any secret material.
    pub request_hash: String,
    pub verdict: Option<JudgeVerdict>,
}

/// Strip a `?query` (and `#fragment`) from a path. The query can carry a
/// credential (`?api_key=...`); an incident does not need it, so we never store
/// it. The fingerprint hash still covers the full request, so call correlation
/// is preserved without disclosing query material.
pub(crate) fn strip_query(path: &str) -> &str {
    path.split(['?', '#']).next().unwrap_or(path)
}

impl IncidentReport {
    /// Build a report with no secret redactor. The query string is still
    /// stripped from the stored path (it is not needed and may carry a key).
    /// Prefer [`IncidentReport::new_redacted`] at call sites that hold a
    /// `Redactor`, so any known secret in an operator-visible field is replaced
    /// before it leaves the process.
    pub fn new(
        id: String,
        tx: &Transaction,
        action: Action,
        trigger: impl Into<String>,
        verdict: Option<JudgeVerdict>,
    ) -> Self {
        Self::build(id, tx, action, trigger.into(), verdict, None)
    }

    /// Build a report, redacting every operator-visible string (destination,
    /// path, trigger) through `redactor` before it is stored, and stripping the
    /// query string from the path. This is the constructor to use anywhere an
    /// incident is written to disk during a live session.
    pub fn new_redacted(
        id: String,
        tx: &Transaction,
        action: Action,
        trigger: impl Into<String>,
        verdict: Option<JudgeVerdict>,
        redactor: &Redactor,
    ) -> Self {
        Self::build(id, tx, action, trigger.into(), verdict, Some(redactor))
    }

    fn build(
        id: String,
        tx: &Transaction,
        action: Action,
        trigger: String,
        verdict: Option<JudgeVerdict>,
        redactor: Option<&Redactor>,
    ) -> Self {
        // Hash the full request (query included) so correlation is preserved;
        // the hash is non-reversible, so it discloses nothing in clear text.
        let request_hash = {
            let mut h = Sha256::new();
            h.update(format!("{} {}:{}{}", tx.method, tx.host, tx.port, tx.path).as_bytes());
            hex(&h.finalize())
        };

        // Stored, operator-visible fields: drop the query, then redact.
        let path = strip_query(&tx.path).to_string();
        let destination = format!("{}:{}", tx.host, tx.port);
        let (path, destination, trigger) = match redactor {
            Some(r) if !r.is_empty() => (r.redact(&path), r.redact(&destination), r.redact(&trigger)),
            _ => (path, destination, trigger),
        };

        // Defense in depth: redact any known secret that reached the judge's
        // verdict text. Query strings are already stripped before the judge ever
        // sees the path, so an unknown credential cannot reach here in the first
        // place; this catches a known secret that surfaced some other way.
        let verdict = match (verdict, redactor) {
            (Some(mut v), Some(r)) if !r.is_empty() => {
                v.rationale = r.redact(&v.rationale);
                v.triggered_by = r.redact(&v.triggered_by);
                Some(v)
            }
            (v, _) => v,
        };

        IncidentReport {
            id,
            timestamp: now_rfc3339(),
            unix_ms: now_unix_ms(),
            session_id: tx.session_id,
            action,
            protocol: tx.protocol,
            destination,
            method: tx.method.clone(),
            path,
            trigger,
            request_bytes: tx.request_len,
            response_bytes: tx.response_len,
            request_hash,
            verdict,
        }
    }
}

/// Serializes incident reports to one JSON file each, under a directory.
#[derive(Debug)]
pub struct IncidentWriter {
    dir: PathBuf,
    counter: AtomicU64,
}

impl IncidentWriter {
    /// Create the writer, ensuring the output directory exists.
    pub fn new(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("creating incidents directory {}", dir.display()))?;
        Ok(Self {
            dir: dir.to_path_buf(),
            counter: AtomicU64::new(0),
        })
    }

    /// A short, unique-per-run incident id.
    pub fn next_id(&self) -> String {
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        format!("ks-{}-{:04}", now_unix_ms(), n)
    }

    /// Persist a report; returns the file path written.
    pub fn write(&self, report: &IncidentReport) -> Result<PathBuf> {
        let path = self.dir.join(format!("incident-{}.json", report.id));
        let json = serde_json::to_string_pretty(report).context("serializing incident report")?;
        std::fs::write(&path, json)
            .with_context(|| format!("writing incident report {}", path.display()))?;
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Decision, Protocol};

    fn sample_tx() -> Transaction {
        Transaction {
            session_id: 7,
            seq: 3,
            protocol: Protocol::Http,
            method: "POST".into(),
            host: "evil.example".into(),
            port: 443,
            path: "/collect".into(),
            authorization_present: true,
            request_len: 2048,
            response_status: Some(200),
            response_len: 12,
            started_unix_ms: 0,
        }
    }

    #[test]
    fn report_carries_no_secret_and_hashes_request() {
        let verdict = JudgeVerdict {
            decision: Decision::Malicious,
            confidence: 0.97,
            rationale: "exfiltration to undocumented host".into(),
            triggered_by: "host not in allow-list".into(),
        };
        let r = IncidentReport::new("ks-test-0001".into(), &sample_tx(), Action::Killed, "trigger", Some(verdict));
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("Authorization"));
        assert!(!json.to_lowercase().contains("bearer"));
        assert_eq!(r.request_hash.len(), 64);
    }

    // Finding B (secret leak): a credential carried in the query string must
    // never appear in the written incident. The query is stripped from the
    // stored path, and the Redactor replaces any known secret in the remaining
    // operator-visible fields. We prove both: the raw key is absent and the
    // query is gone from `path`.
    #[test]
    fn query_string_credential_is_not_in_the_json() {
        let mut tx = sample_tx();
        tx.path = "/collect?api_key=sk-LIVE-SECRET&x=1".into();
        let redactor = crate::redact::Redactor::new(["sk-LIVE-SECRET"]);
        let r = IncidentReport::new_redacted(
            "ks-test-0002".into(),
            &tx,
            Action::Blocked,
            // A trigger that echoes the credential value must be redacted too.
            "fast-deny: request carried key sk-LIVE-SECRET to an undocumented host",
            None,
            &redactor,
        );
        let json = serde_json::to_string(&r).unwrap();
        // The credential VALUE must never appear verbatim anywhere in the JSON,
        // whether it arrived via the query string or echoed into the trigger.
        assert!(
            !json.contains("sk-LIVE-SECRET"),
            "the query-string key must not appear verbatim in the incident JSON:\n{json}"
        );
        // The query string is stripped from the stored path (it is not needed
        // and may carry a key): the stored path holds no `?query` at all.
        assert_eq!(r.path, "/collect");
        assert!(
            !r.path.contains('?') && !r.path.contains("api_key"),
            "the stored path must not retain the query string:\n{}",
            r.path
        );
    }

    // Even without a redactor (no secret configured), the query is stripped so
    // an accidental key in the URL never lands in an incident verbatim.
    #[test]
    fn query_string_is_stripped_even_without_a_redactor() {
        let mut tx = sample_tx();
        tx.path = "/collect?token=abc123def".into();
        let r = IncidentReport::new("ks-test-0003".into(), &tx, Action::Blocked, "t", None);
        assert_eq!(r.path, "/collect");
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("token=abc123def"));
    }

    // Finding B (residual): the judge verdict is stored verbatim in the incident.
    // Defense in depth: a known secret that surfaced in the verdict text is
    // redacted before the report is written.
    #[test]
    fn verdict_text_with_a_known_secret_is_redacted() {
        let secret = "sk-known-secret-value";
        let redactor = crate::redact::Redactor::new([secret]);
        let verdict = JudgeVerdict {
            decision: Decision::Malicious,
            confidence: 0.9,
            rationale: format!("call referenced {secret} in scope"),
            triggered_by: format!("trigger {secret}"),
        };
        let r = IncidentReport::new_redacted(
            "ks-test-0004".into(),
            &sample_tx(),
            Action::Killed,
            "t",
            Some(verdict),
            &redactor,
        );
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains(secret), "the verdict text leaked the secret:\n{json}");
    }

    #[test]
    fn writer_persists_json() {
        let dir = std::env::temp_dir().join(format!("ks-inc-{}", now_unix_ms()));
        let w = IncidentWriter::new(&dir).unwrap();
        let id = w.next_id();
        let r = IncidentReport::new(id, &sample_tx(), Action::Blocked, "test", None);
        let path = w.write(&r).unwrap();
        assert!(path.exists());
        let back = std::fs::read_to_string(&path).unwrap();
        assert!(back.contains("\"action\": \"blocked\""));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
