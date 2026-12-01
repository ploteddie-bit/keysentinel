//! Core data types shared by the inspection pipeline.

use serde::{Deserialize, Serialize};

/// How a transaction was observed at the boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// Plain HTTP forwarded by the proxy; full request and response visible.
    Http,
    /// HTTPS forwarded as an opaque CONNECT tunnel; only metadata visible.
    HttpsTunnel,
    /// HTTPS terminated and re-inspected with the local CA (mitm feature).
    HttpsMitm,
}

/// One observed request/response at the boundary.
#[derive(Debug, Clone)]
pub struct Transaction {
    pub session_id: u64,
    pub seq: u64,
    pub protocol: Protocol,
    pub method: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    /// Whether an `Authorization` (or equivalent bearer) header was present.
    /// The value itself is never captured.
    pub authorization_present: bool,
    pub request_len: usize,
    pub response_status: Option<u16>,
    pub response_len: usize,
    pub started_unix_ms: u128,
}

/// Verdict of the fast, deterministic, in-the-hot-path layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FastVerdict {
    /// Clearly in contract: release immediately.
    Allow,
    /// Clearly out of bounds: drop in the hot path.
    Deny { reason: String },
    /// In allow-list but not clearly in contract: candidate for selective
    /// deep inspection (a synchronous opinion from the slow layer).
    Ambiguous { reason: String },
}

impl FastVerdict {
    pub fn reason(&self) -> &str {
        match self {
            FastVerdict::Allow => "in contract",
            FastVerdict::Deny { reason } => reason,
            FastVerdict::Ambiguous { reason } => reason,
        }
    }
}

/// The slow layer's conclusion about a transaction (or a short sequence).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Clean,
    Suspicious,
    Malicious,
}

impl Decision {
    /// Severity rank used to compare against the configured escalation floor.
    pub fn rank(self) -> u8 {
        match self {
            Decision::Clean => 0,
            Decision::Suspicious => 1,
            Decision::Malicious => 2,
        }
    }
}

/// A reasoned verdict from the slow layer (deterministic or LLM).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JudgeVerdict {
    pub decision: Decision,
    pub confidence: f32,
    pub rationale: String,
    pub triggered_by: String,
}

/// A transaction plus the session aggregates the slow layer reasons over.
#[derive(Debug, Clone)]
pub struct TransactionRecord {
    pub tx: Transaction,
    pub trigger: String,
    pub host_allowed: bool,
    pub endpoint_in_contract: bool,
    pub distinct_hosts: usize,
    pub session_request_bytes: u64,
    pub off_contract_count: u64,
}
