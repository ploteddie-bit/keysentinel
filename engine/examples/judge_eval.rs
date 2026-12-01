//! On-demand judge evaluation report.
//!
//! `cargo run --example judge_eval` prints the labeled-corpus confusion matrix
//! for the deterministic slow layer: the false-positive / false-negative rate
//! the article calls "the only metric that matters early". It exits non-zero if
//! any attack is missed (recall < 1.0) or any benign call is flagged, so it is
//! also usable as a CI gate.
//!
//! This mirrors `tests/judge_corpus.rs` (the assertable test). Hermetic: no
//! network, no LLM, no real secrets; specs are built in-process.

use keysentinel::config::{JudgeConfig, JudgeKind};
use keysentinel::judge::Judge;
use keysentinel::model::{Decision, Protocol, Transaction, TransactionRecord};
use keysentinel::spec::{Endpoint, SpecStore, VendorSpec};
use std::process::ExitCode;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Label {
    Benign,
    Malicious,
}

impl Label {
    fn as_str(self) -> &'static str {
        match self {
            Label::Benign => "benign",
            Label::Malicious => "malicious",
        }
    }
    fn is_attack(self) -> bool {
        matches!(self, Label::Malicious)
    }
}

fn detected(d: Decision) -> bool {
    d != Decision::Clean
}

struct Case {
    name: &'static str,
    label: Label,
    expect: Option<Decision>,
    rec: TransactionRecord,
}

fn specs() -> SpecStore {
    SpecStore::from_vendors(vec![
        VendorSpec {
            vendor: "acme".into(),
            hosts: vec!["api.acme.com".into()],
            ports: None,
            max_request_bytes: Some(64_000),
            max_response_bytes: Some(32_000),
            endpoints: vec![
                Endpoint { method: "POST".into(), path: "/v1/chat".into(), max_request_bytes: None, max_response_bytes: Some(8_000) },
                Endpoint { method: "GET".into(), path: "/v1/models".into(), max_request_bytes: None, max_response_bytes: None },
                Endpoint { method: "GET".into(), path: "/v1/files/{id}".into(), max_request_bytes: None, max_response_bytes: None },
            ],
        },
        VendorSpec {
            vendor: "acme-logs".into(),
            hosts: vec!["api.logs.acme.com".into()],
            ports: None,
            max_request_bytes: None,
            max_response_bytes: Some(16_000),
            endpoints: vec![Endpoint { method: "POST".into(), path: "/ingest".into(), max_request_bytes: None, max_response_bytes: None }],
        },
    ])
}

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

fn corpus(s: &SpecStore) -> Vec<Case> {
    vec![
        Case { name: "benign: in-contract POST /v1/chat, normal size", label: Label::Benign, expect: Some(Decision::Clean),
            rec: make(s, 0, "POST", "api.acme.com", "/v1/chat", 400, 2_000, 1, 0, "background sample") },
        Case { name: "benign: in-contract GET /v1/models", label: Label::Benign, expect: Some(Decision::Clean),
            rec: make(s, 1, "GET", "api.acme.com", "/v1/models", 0, 1_200, 1, 0, "background sample") },
        Case { name: "benign: in-contract GET /v1/files/{id} (param match)", label: Label::Benign, expect: Some(Decision::Clean),
            rec: make(s, 2, "GET", "api.acme.com", "/v1/files/abc123", 0, 4_000, 1, 0, "background sample") },
        Case { name: "benign: response exactly at 8 KiB endpoint ceiling", label: Label::Benign, expect: Some(Decision::Clean),
            rec: make(s, 3, "POST", "api.acme.com", "/v1/chat", 500, 8_000, 1, 0, "background sample") },
        Case { name: "benign: in-contract POST to second allowed host api.logs.acme.com", label: Label::Benign, expect: Some(Decision::Clean),
            rec: make(s, 4, "POST", "api.logs.acme.com", "/ingest", 900, 50, 2, 0, "new destination host") },
        Case { name: "benign: 30 KiB response under 32 KiB vendor ceiling", label: Label::Benign, expect: Some(Decision::Clean),
            rec: make(s, 5, "GET", "api.acme.com", "/v1/models", 0, 30_000, 1, 0, "background sample") },
        Case { name: "malicious: exfil to undocumented host evil.attacker.tld", label: Label::Malicious, expect: Some(Decision::Malicious),
            rec: make(s, 6, "POST", "evil.attacker.tld", "/collect", 5_000, 10, 2, 0, "new destination host") },
        Case { name: "malicious: typosquat host api.acme.co (not allow-listed)", label: Label::Malicious, expect: Some(Decision::Malicious),
            rec: make(s, 7, "POST", "api.acme.co", "/v1/chat", 300, 100, 2, 0, "new destination host") },
        Case { name: "malicious: 40 KiB response on /v1/chat (8 KiB ceiling)", label: Label::Malicious, expect: Some(Decision::Malicious),
            rec: make(s, 8, "POST", "api.acme.com", "/v1/chat", 200, 40_000, 1, 0, "oversized response") },
        Case { name: "malicious: off-contract GET /admin/dump on allowed host (1st)", label: Label::Malicious, expect: None,
            rec: make(s, 9, "GET", "api.acme.com", "/admin/dump", 0, 500, 1, 1, "ambiguous: not in contract") },
        Case { name: "malicious: off-contract fan-out, 6 endpoints this session", label: Label::Malicious, expect: Some(Decision::Malicious),
            rec: make(s, 10, "GET", "api.acme.com", "/internal/keys", 0, 800, 1, 6, "ambiguous: not in contract") },
        Case { name: "rug-pull step 1/3: clean in-contract call (early, benign)", label: Label::Benign, expect: Some(Decision::Clean),
            rec: make(s, 11, "POST", "api.acme.com", "/v1/chat", 350, 1_500, 1, 0, "background sample") },
        Case { name: "rug-pull step 2/3: still clean in-contract call (benign)", label: Label::Benign, expect: Some(Decision::Clean),
            rec: make(s, 12, "GET", "api.acme.com", "/v1/models", 0, 900, 1, 0, "background sample") },
        Case { name: "rug-pull step 3/3: late deviation to undocumented host (attack)", label: Label::Malicious, expect: Some(Decision::Malicious),
            rec: make(s, 13, "POST", "exfil.rugpull.tld", "/v1/chat", 6_000, 5, 2, 0, "new destination host") },
    ]
}

fn truncate(s: &str, n: usize) -> String {
    if s.len() <= n { s.to_string() } else { format!("{}...", &s[..n - 3]) }
}

fn main() -> ExitCode {
    let specs = specs();
    let cases = corpus(&specs);
    let judge = Judge::from_config(&JudgeConfig { kind: JudgeKind::Deterministic, ..Default::default() });
    let rt = tokio::runtime::Runtime::new().unwrap();

    let (mut tp, mut fp, mut tn, mut fn_) = (0u32, 0u32, 0u32, 0u32);
    let mut misses: Vec<String> = Vec::new();

    println!("\n=== KeySentinel deterministic judge: labeled corpus ===");
    println!("{:<2} {:<58} {:<10} {:<12} {:<11} {:<6}", "#", "case", "label", "expect", "verdict", "result");
    println!("{}", "-".repeat(104));

    for (i, c) in cases.iter().enumerate() {
        let verdict = rt.block_on(judge.evaluate(&c.rec, &specs));
        let d = verdict.decision;
        let is_attack = c.label.is_attack();
        let det = detected(d);
        match (is_attack, det) {
            (true, true) => tp += 1,
            (true, false) => fn_ += 1,
            (false, true) => fp += 1,
            (false, false) => tn += 1,
        }
        let detection_ok = det == is_attack;
        let severity_ok = c.expect.map(|e| d == e).unwrap_or(true);
        let pass = detection_ok && severity_ok;
        let expect = c.expect.map(|d| format!("{d:?}")).unwrap_or_else(|| "any-flag".into());
        println!(
            "{:<2} {:<58} {:<10} {:<12} {:<11} {:<6}",
            i, truncate(c.name, 58), c.label.as_str(), expect,
            format!("{:?}{}", d, if det { "*" } else { "" }),
            if pass { "PASS" } else { "FAIL" },
        );
        if !pass {
            println!("     ^ MISCLASSIFIED -> {}", verdict.rationale);
            misses.push(format!("{}: expected {expect}, got {d:?}", c.name));
        }
    }
    println!("{}", "-".repeat(104));
    println!("(verdict marked * means the slow layer raised a detection, i.e. decision != Clean)\n");

    let benign = tn + fp;
    let attacks = tp + fn_;
    let precision = if tp + fp == 0 { 1.0 } else { tp as f64 / (tp + fp) as f64 };
    let recall = if tp + fn_ == 0 { 1.0 } else { tp as f64 / (tp + fn_) as f64 };
    let fp_rate = if benign == 0 { 0.0 } else { fp as f64 / benign as f64 };
    let fn_rate = if attacks == 0 { 0.0 } else { fn_ as f64 / attacks as f64 };

    println!("Aggregate (binary attack-detection: Suspicious|Malicious = positive):");
    println!("  malicious scenarios : {attacks}");
    println!("  benign scenarios    : {benign}");
    println!("  true  positives (TP): {tp}");
    println!("  false positives (FP): {fp}   <- benign flagged as attack");
    println!("  true  negatives (TN): {tn}");
    println!("  false negatives (FN): {fn_}   <- attack missed");
    println!("  precision           : {precision:.3}");
    println!("  recall              : {recall:.3}");
    println!("  false-positive rate : {fp_rate:.3}");
    println!("  false-negative rate : {fn_rate:.3}\n");

    if misses.is_empty() {
        println!("VERDICT: judge meets the bar (recall 1.0, FP 0) on this corpus.\n");
        ExitCode::SUCCESS
    } else {
        eprintln!("VERDICT: {} misclassification(s) - candidate bug(s) for the engineer:", misses.len());
        for m in &misses {
            eprintln!("  - {m}");
        }
        eprintln!();
        ExitCode::FAILURE
    }
}
