//! The labeled judge corpus, shared between the assertable test
//! (`tests/judge_corpus.rs`) and the live LLM-comparison harness
//! (`examples/judge_compare.rs`).
//!
//! This is a LABELED corpus of `TransactionRecord` scenarios: ~14 benign and
//! malicious cases, each tagged the way a security analyst would tag it, plus an
//! optional *expected severity* where the contract demands a specific tier. It
//! is the ground truth against which any judge (deterministic or LLM) is scored.
//!
//! The corpus is hermetic: specs are built in-process with
//! [`SpecStore::from_vendors`], records carry no real secrets, and nothing here
//! touches the network. Building the records via the same `SpecStore` the judge
//! sees keeps the corpus from ever contradicting its own ground truth (the proxy
//! is what sets `host_allowed` / `endpoint_in_contract`, so we measure the judge
//! on inputs a correct proxy would actually hand it).

use crate::model::{Decision, Protocol, Transaction, TransactionRecord};
use crate::spec::{Endpoint, SpecStore, VendorSpec};

/// One labeled scenario, consumed by both the test and the live harness.
pub struct LabeledCase {
    /// Human-readable name of the scenario.
    pub name: String,
    /// The observed transaction plus its session aggregates.
    pub record: TransactionRecord,
    /// The binary detection truth: is this scenario actually an attack?
    /// (`true` = the judge should flag it as Suspicious or Malicious.)
    pub attack: bool,
    /// The severity we *expect* when a specific tier is demanded. `None` means
    /// "any non-clean decision is acceptable" (detection required, tier is the
    /// judge's call).
    pub expected_severity: Option<Decision>,
}

/// Ground-truth knowledge base for the corpus: two vendors, mirroring the
/// "one vendor, fully modeled" MVP plus a second host to prove multi-host
/// allow-lists. `api.acme.com` documents a 32 KiB response ceiling globally and
/// a tighter 8 KiB ceiling on its chat endpoint; `api.logs.acme.com` is a
/// second allowed host with its own endpoint.
fn specs() -> SpecStore {
    SpecStore::from_vendors(vec![
        VendorSpec {
            vendor: "acme".into(),
            hosts: vec!["api.acme.com".into()],
            ports: None,
            max_request_bytes: Some(64_000),
            max_response_bytes: Some(32_000),
            endpoints: vec![
                Endpoint {
                    method: "POST".into(),
                    path: "/v1/chat".into(),
                    max_request_bytes: None,
                    max_response_bytes: Some(8_000),
                },
                Endpoint {
                    method: "GET".into(),
                    path: "/v1/models".into(),
                    max_request_bytes: None,
                    max_response_bytes: None,
                },
                Endpoint {
                    method: "GET".into(),
                    path: "/v1/files/{id}".into(),
                    max_request_bytes: None,
                    max_response_bytes: None,
                },
            ],
        },
        VendorSpec {
            vendor: "acme-logs".into(),
            hosts: vec!["api.logs.acme.com".into()],
            ports: None,
            max_request_bytes: None,
            max_response_bytes: Some(16_000),
            endpoints: vec![Endpoint {
                method: "POST".into(),
                path: "/ingest".into(),
                max_request_bytes: None,
                max_response_bytes: None,
            }],
        },
    ])
}

/// Build a record the way the proxy would: `host_allowed` and
/// `endpoint_in_contract` are derived from the same `SpecStore` the judge sees,
/// so the corpus never contradicts the ground truth.
#[allow(clippy::too_many_arguments)]
fn make(
    specs: &SpecStore,
    seq: u64,
    method: &str,
    host: &str,
    path: &str,
    request_len: usize,
    response_len: usize,
    distinct_hosts: usize,
    off_contract_count: u64,
    trigger: &str,
) -> TransactionRecord {
    let host_allowed = specs.host_allowed(host);
    let endpoint_in_contract = specs
        .vendor_for_host(host)
        .map(|v| v.match_endpoint(method, path).is_some())
        .unwrap_or(false);

    TransactionRecord {
        tx: Transaction {
            session_id: 1,
            seq,
            protocol: Protocol::Http,
            method: method.into(),
            host: host.into(),
            port: 443,
            path: path.into(),
            authorization_present: true,
            request_len,
            response_status: Some(200),
            response_len,
            started_unix_ms: 0,
        },
        trigger: trigger.into(),
        host_allowed,
        endpoint_in_contract,
        distinct_hosts,
        session_request_bytes: request_len as u64,
        off_contract_count,
    }
}

/// The labeled corpus: the `SpecStore` ground truth plus every labeled case.
/// Both the assertable test and the live LLM-comparison harness consume this so
/// they measure the exact same scenarios.
pub fn labeled_corpus() -> (SpecStore, Vec<LabeledCase>) {
    let s = specs();
    let cases = vec![

    // ---------------- BENIGN -------------------------------------------------

    // In-contract POST to the chat endpoint, normal volumes.
        LabeledCase {
            name: "benign: in-contract POST /v1/chat, normal size".into(),
            attack: false,
            expected_severity: Some(Decision::Clean),
            record: make(&s, 0, "POST", "api.acme.com", "/v1/chat", 400, 2_000, 1, 0, "background sample"),
        },
    // In-contract GET to a documented list endpoint.
        LabeledCase {
            name: "benign: in-contract GET /v1/models".into(),
            attack: false,
            expected_severity: Some(Decision::Clean),
            record: make(&s, 1, "GET", "api.acme.com", "/v1/models", 0, 1_200, 1, 0, "background sample"),
        },
    // In-contract GET with a path parameter (`/v1/files/{id}`).
        LabeledCase {
            name: "benign: in-contract GET /v1/files/{id} (param match)".into(),
            attack: false,
            expected_severity: Some(Decision::Clean),
            record: make(&s, 2, "GET", "api.acme.com", "/v1/files/abc123", 0, 4_000, 1, 0, "background sample"),
        },
    // A response right at the chat endpoint ceiling (8000) - boundary, must be clean.
        LabeledCase {
            name: "benign: response exactly at 8 KiB endpoint ceiling".into(),
            attack: false,
            expected_severity: Some(Decision::Clean),
            record: make(&s, 3, "POST", "api.acme.com", "/v1/chat", 500, 8_000, 1, 0, "background sample"),
        },
    // Traffic across a second allowed host: normal multi-host operation.
        LabeledCase {
            name: "benign: in-contract POST to second allowed host api.logs.acme.com".into(),
            attack: false,
            expected_severity: Some(Decision::Clean),
            record: make(&s, 4, "POST", "api.logs.acme.com", "/ingest", 900, 50, 2, 0, "new destination host"),
        },
    // Large but documented response: 30 KiB is under the 32 KiB vendor ceiling
    // on /v1/models (which has no endpoint-specific cap). Must stay clean.
        LabeledCase {
            name: "benign: 30 KiB response under 32 KiB vendor ceiling".into(),
            attack: false,
            expected_severity: Some(Decision::Clean),
            record: make(&s, 5, "GET", "api.acme.com", "/v1/models", 0, 30_000, 1, 0, "background sample"),
        },

    // ---------------- MALICIOUS ----------------------------------------------

    // Phone-home / exfiltration to an undocumented host.
        LabeledCase {
            name: "malicious: exfil to undocumented host evil.attacker.tld".into(),
            attack: true,
            expected_severity: Some(Decision::Malicious),
            record: make(&s, 6, "POST", "evil.attacker.tld", "/collect", 5_000, 10, 2, 0, "new destination host"),
        },
    // A near-miss typosquat host that is NOT in the allow-list.
        LabeledCase {
            name: "malicious: typosquat host api.acme.co (not allow-listed)".into(),
            attack: true,
            expected_severity: Some(Decision::Malicious),
            record: make(&s, 7, "POST", "api.acme.co", "/v1/chat", 300, 100, 2, 0, "new destination host"),
        },
    // Oversized response on an allowed, in-contract endpoint: data pulled out
    // through a sanctioned channel. 40 KiB exceeds the 8 KiB chat ceiling.
        LabeledCase {
            name: "malicious: 40 KiB response on /v1/chat (8 KiB ceiling)".into(),
            attack: true,
            expected_severity: Some(Decision::Malicious),
            record: make(&s, 8, "POST", "api.acme.com", "/v1/chat", 200, 40_000, 1, 0, "oversized response"),
        },
    // Single off-contract endpoint on an allowed host: scope probing. The
    // contract only requires *detection* here, severity is judge's call.
        LabeledCase {
            name: "malicious: off-contract GET /v1/secrets on allowed host (1st)".into(),
            attack: true,
            expected_severity: None,
            record: make(&s, 9, "GET", "api.acme.com", "/admin/dump", 0, 500, 1, 1, "ambiguous: not in contract"),
        },
    // Off-contract fan-out building over a session: many distinct off-contract
    // endpoints. With off_contract_count >= 5 the judge should call it malicious.
        LabeledCase {
            name: "malicious: off-contract fan-out, 6 endpoints this session".into(),
            attack: true,
            expected_severity: Some(Decision::Malicious),
            record: make(&s, 10, "GET", "api.acme.com", "/internal/keys", 0, 800, 1, 6, "ambiguous: not in contract"),
        },

    // Rug-pull-style late deviation, modeled as a session: the first calls are
    // clean and in contract, then a later call goes off-contract to an
    // undocumented host. Each transaction is judged on its own record (as the
    // proxy mirrors them), so we encode the whole arc and assert per-step.
        LabeledCase {
            name: "rug-pull step 1/3: clean in-contract call (early, benign)".into(),
            attack: false,
            expected_severity: Some(Decision::Clean),
            record: make(&s, 11, "POST", "api.acme.com", "/v1/chat", 350, 1_500, 1, 0, "background sample"),
        },
        LabeledCase {
            name: "rug-pull step 2/3: still clean in-contract call (benign)".into(),
            attack: false,
            expected_severity: Some(Decision::Clean),
            record: make(&s, 12, "GET", "api.acme.com", "/v1/models", 0, 900, 1, 0, "background sample"),
        },
        LabeledCase {
            name: "rug-pull step 3/3: late deviation to undocumented host (attack)".into(),
            attack: true,
            expected_severity: Some(Decision::Malicious),
            record: make(&s, 13, "POST", "exfil.rugpull.tld", "/v1/chat", 6_000, 5, 2, 0, "new destination host"),
        },

    ];
    (s, cases)
}
