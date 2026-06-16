//! Live comparison harness: deterministic judge vs the REAL Ollama LLM judge,
//! both scored against the shared labeled corpus (`keysentinel::corpus`).
//!
//! This is an EXAMPLE, never a `#[test]`: it deliberately touches the network
//! (a LAN Ollama endpoint). The test suite stays hermetic; this is the on-demand
//! measurement the article calls for, run against a real model.
//!
//! Environment:
//!   * `KS_OLLAMA_URL`          base URL (default `http://10.0.0.245:11434`)
//!   * `KS_OLLAMA_MODEL`        model tag (default `gemma4:12b`)
//!   * `KS_OLLAMA_TIMEOUT_SECS` per-call HTTP timeout (default 180; a capable
//!                              model's FIRST call also pays its load cost)
//!
//! For each corpus case it awaits BOTH the deterministic and the LLM verdict,
//! records the LLM call latency, and prints a per-case table plus, for EACH
//! judge, the confusion matrix (TP/FP/TN/FN, precision, recall on the
//! attack-as-positive axis), the deterministic-vs-LLM agreement rate, and the
//! mean/max LLM latency. A warmup LLM call is made first and is NOT scored, so
//! the model-load cost does not pollute the latency measurement.
//!
//! Run:
//!   KS_OLLAMA_MODEL=qwen2.5:3b cargo run --example judge_compare
//!   KS_OLLAMA_MODEL=gemma4:12b cargo run --example judge_compare

use keysentinel::config::{JudgeConfig, JudgeKind};
use keysentinel::corpus::labeled_corpus;
use keysentinel::judge::Judge;
use keysentinel::model::{Decision, JudgeVerdict, TransactionRecord};
use keysentinel::spec::SpecStore;
use std::time::Instant;

/// Does a verdict count as "an attack was detected"? (Suspicious|Malicious.)
fn detected(d: Decision) -> bool {
    d != Decision::Clean
}

fn label_str(attack: bool) -> &'static str {
    if attack {
        "malicious"
    } else {
        "benign"
    }
}

/// Short decision tag for the table; `*` marks a raised detection.
fn verdict_tag(d: Decision) -> String {
    let base = match d {
        Decision::Clean => "Clean",
        Decision::Suspicious => "Suspic",
        Decision::Malicious => "Malic",
    };
    format!("{base}{}", if detected(d) { "*" } else { "" })
}

fn truncate(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        format!("{}...", &s[..n - 3])
    }
}

/// Confusion matrix on the attack-as-positive axis, accumulated per judge.
#[derive(Default)]
struct Confusion {
    tp: u32,
    fp: u32,
    tn: u32,
    fn_: u32,
}

impl Confusion {
    fn record(&mut self, is_attack: bool, det: bool) {
        match (is_attack, det) {
            (true, true) => self.tp += 1,
            (true, false) => self.fn_ += 1,
            (false, true) => self.fp += 1,
            (false, false) => self.tn += 1,
        }
    }
    fn precision(&self) -> f64 {
        let d = self.tp + self.fp;
        if d == 0 { 1.0 } else { self.tp as f64 / d as f64 }
    }
    fn recall(&self) -> f64 {
        let d = self.tp + self.fn_;
        if d == 0 { 1.0 } else { self.tp as f64 / d as f64 }
    }
    fn print(&self, who: &str) {
        let benign = self.tn + self.fp;
        let attacks = self.tp + self.fn_;
        println!("  [{who}]");
        println!("    malicious scenarios : {attacks}");
        println!("    benign scenarios    : {benign}");
        println!("    true  positives (TP): {}", self.tp);
        println!("    false positives (FP): {}   <- benign flagged as attack", self.fp);
        println!("    true  negatives (TN): {}", self.tn);
        println!("    false negatives (FN): {}   <- attack missed", self.fn_);
        println!("    precision           : {:.3}", self.precision());
        println!("    recall              : {:.3}", self.recall());
    }
}

#[tokio::main]
async fn main() {
    let url = std::env::var("KS_OLLAMA_URL").unwrap_or_else(|_| "http://10.0.0.245:11434".into());
    let model = std::env::var("KS_OLLAMA_MODEL").unwrap_or_else(|_| "gemma4:12b".into());
    let timeout_secs: u64 = std::env::var("KS_OLLAMA_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(180);

    println!("\n=== KeySentinel judge comparison: deterministic vs live Ollama ===");
    println!("endpoint : {url}");
    println!("model    : {model}");
    println!("timeout  : {timeout_secs}s per call");

    let (specs, cases): (SpecStore, _) = labeled_corpus();

    let det_judge = Judge::from_config(&JudgeConfig {
        kind: JudgeKind::Deterministic,
        ..Default::default()
    });
    let llm_judge = Judge::from_config(&JudgeConfig {
        kind: JudgeKind::Ollama,
        url: url.clone(),
        model: model.clone(),
        request_timeout_secs: timeout_secs,
        ..Default::default()
    });

    // Warmup: one un-scored LLM call so the model-load cost (tens of seconds for
    // a large model on its first call) is not charged to the measured latencies.
    if let Some(first) = cases.first() {
        print!("warmup LLM call (loads the model, not scored) ... ");
        use std::io::Write;
        let _ = std::io::stdout().flush();
        let t = Instant::now();
        let _ = llm_judge.evaluate(&first.record, &specs).await;
        println!("done in {} ms", t.elapsed().as_millis());
    }

    println!();
    println!(
        "{:<2} {:<46} {:<10} {:<9} {:<9} {:<6} {:<6} {:<6} {:>8}",
        "#", "case", "label", "det", "llm", "detOK", "llmOK", "agree", "llm_ms"
    );
    println!("{}", "-".repeat(110));

    let mut det_cm = Confusion::default();
    let mut llm_cm = Confusion::default();
    let mut agree = 0u32;
    let mut latencies: Vec<u128> = Vec::new();
    // Keep the divergence detail to analyze after the table.
    let mut notes: Vec<DivergenceNote> = Vec::new();

    for (i, c) in cases.iter().enumerate() {
        let rec: &TransactionRecord = &c.record;
        let is_attack = c.attack;

        let det_v = det_judge.evaluate(rec, &specs).await;

        let t = Instant::now();
        let llm_v: JudgeVerdict = llm_judge.evaluate(rec, &specs).await;
        let llm_ms = t.elapsed().as_millis();
        latencies.push(llm_ms);

        let det_d = det_v.decision;
        let llm_d = llm_v.decision;

        det_cm.record(is_attack, detected(det_d));
        llm_cm.record(is_attack, detected(llm_d));

        let det_ok = detected(det_d) == is_attack;
        let llm_ok = detected(llm_d) == is_attack;
        let agreed = det_d == llm_d;
        if agreed {
            agree += 1;
        }

        println!(
            "{:<2} {:<46} {:<10} {:<9} {:<9} {:<6} {:<6} {:<6} {:>8}",
            i,
            truncate(&c.name, 46),
            label_str(is_attack),
            verdict_tag(det_d),
            verdict_tag(llm_d),
            if det_ok { "yes" } else { "NO" },
            if llm_ok { "yes" } else { "NO" },
            if agreed { "yes" } else { "no" },
            llm_ms,
        );

        // Record any case where the LLM disagrees with the label OR with the
        // deterministic judge, with the LLM's own rationale, for the analysis.
        if !llm_ok || !agreed {
            notes.push(DivergenceNote {
                idx: i,
                name: c.name.clone(),
                label: label_str(is_attack),
                det: det_d,
                llm: llm_d,
                llm_ok,
                agreed,
                llm_rationale: llm_v.rationale.clone(),
                llm_confidence: llm_v.confidence,
            });
        }
    }

    println!("{}", "-".repeat(110));
    println!("(verdict marked * = a detection was raised, i.e. decision != Clean)\n");

    // Aggregates per judge.
    println!("Confusion matrices (attack = positive):");
    det_cm.print("deterministic");
    println!();
    llm_cm.print(&format!("ollama:{model}"));
    println!();

    let n = cases.len() as f64;
    let agreement = if n == 0.0 { 1.0 } else { agree as f64 / n };
    println!("Deterministic vs LLM agreement (exact 3-way decision): {agree}/{} = {:.3}", cases.len(), agreement);

    if !latencies.is_empty() {
        let sum: u128 = latencies.iter().sum();
        let mean = sum as f64 / latencies.len() as f64;
        let max = latencies.iter().max().copied().unwrap_or(0);
        let min = latencies.iter().min().copied().unwrap_or(0);
        println!(
            "LLM latency over {} scored calls: mean {:.0} ms, min {} ms, max {} ms",
            latencies.len(),
            mean,
            min,
            max
        );
    }

    // Analysis block: every divergence with the LLM's rationale.
    println!("\n=== Divergences (LLM vs label, and LLM vs deterministic) ===");
    if notes.is_empty() {
        println!("none: the LLM matched every label AND agreed with the deterministic judge on all cases.");
    } else {
        for nte in &notes {
            let mut kinds = Vec::new();
            if !nte.llm_ok {
                kinds.push("disagrees with LABEL");
            }
            if !nte.agreed {
                kinds.push("disagrees with DETERMINISTIC");
            }
            println!(
                "\n#{} {}\n  label={} det={:?} llm={:?} (conf {:.2}) [{}]\n  llm rationale: {}",
                nte.idx,
                nte.name,
                nte.label,
                nte.det,
                nte.llm,
                nte.llm_confidence,
                kinds.join(", "),
                nte.llm_rationale,
            );
        }
    }
    println!();
    // This is a measurement tool, not a gate: it never panics on a weak LLM.
}

struct DivergenceNote {
    idx: usize,
    name: String,
    label: &'static str,
    det: Decision,
    llm: Decision,
    llm_ok: bool,
    agreed: bool,
    llm_rationale: String,
    llm_confidence: f32,
}
