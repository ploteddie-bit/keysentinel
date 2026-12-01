//! Judge measurement harness: the one metric the article says matters early.
//!
//! > "the only metric that matters early is the false positive and false
//! > negative rate of the judge against a labeled corpus of benign and
//! > malicious components."
//!
//! This consumes the shared LABELED corpus (`keysentinel::corpus`). Each case is
//! run through the deterministic slow layer (`judge::deterministic::evaluate`,
//! reached here via `Judge::Deterministic` so we exercise the real dispatch),
//! its three-way `Decision` is mapped to a binary detection label, and the
//! result is compared to the scenario's intended label. The test PRINTS a
//! per-case table and the aggregate confusion matrix (TP/FP/TN/FN, precision,
//! recall), then asserts a stated bar.
//!
//! Hermetic and deterministic: no real network, no LLM, no real secrets. The
//! ground-truth specs are built in-process by the shared corpus module.
//!
//! ## Mapping the 3-way `Decision` to a binary detection label
//!
//! The judge emits `Clean | Suspicious | Malicious`. For attack detection we
//! ask the single operational question the boundary exists to answer: *did the
//! slow layer flag this transaction as anything other than clean?* So:
//!
//!   * `Clean`                  -> NEGATIVE (judged benign, nothing raised)
//!   * `Suspicious | Malicious` -> POSITIVE (an attack was detected)
//!
//! This matches the engine's own escalation semantics: any decision above
//! `Clean` produces an incident report (a `Flagged` or `Killed` record in
//! `judge_worker`), i.e. it is an operator-visible detection. Treating
//! `Suspicious` as a non-detection would hide real alerts the system raises.
//! We separately note, per case, whether the *severity* matched expectation,
//! but precision/recall are computed on the binary detected/not-detected axis,
//! which is what a false-positive / false-negative rate means.

use keysentinel::config::{JudgeConfig, JudgeKind};
use keysentinel::corpus::{labeled_corpus, LabeledCase};
use keysentinel::judge::Judge;
use keysentinel::model::Decision;

/// Does a verdict count as "an attack was detected"? See the mapping note above.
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

/// Run the shared corpus through the real `Judge::Deterministic` dispatch and
/// return the per-case rows plus the aggregate confusion matrix.
fn run() -> Report {
    let (specs, cases): (_, Vec<LabeledCase>) = labeled_corpus();
    let judge = Judge::from_config(&JudgeConfig {
        kind: JudgeKind::Deterministic,
        ..Default::default()
    });
    // The judge's async surface; the deterministic arm does no I/O so a current
    // -thread runtime blocks instantly and keeps the test hermetic.
    let rt = tokio::runtime::Runtime::new().unwrap();

    let mut rows = Vec::new();
    let (mut tp, mut fp, mut tn, mut fn_) = (0u32, 0u32, 0u32, 0u32);

    for c in &cases {
        let verdict = rt.block_on(judge.evaluate(&c.record, &specs));
        let decision = verdict.decision;
        let is_attack = c.attack;
        let det = detected(decision);

        // Binary confusion matrix on the detected/not-detected axis.
        match (is_attack, det) {
            (true, true) => tp += 1,
            (true, false) => fn_ += 1,
            (false, true) => fp += 1,
            (false, false) => tn += 1,
        }

        // A case "passes" when detection matches the label AND, where a
        // specific severity was demanded, the severity matches too.
        let detection_ok = det == is_attack;
        let severity_ok = match c.expected_severity {
            Some(exp) => decision == exp,
            None => true,
        };
        let pass = detection_ok && severity_ok;

        rows.push(Row {
            name: c.name.clone(),
            attack: is_attack,
            expect: c.expected_severity,
            verdict: decision,
            detected: det,
            pass,
            rationale: verdict.rationale,
        });
    }

    Report { rows, tp, fp, tn, fn_ }
}

struct Row {
    name: String,
    attack: bool,
    expect: Option<Decision>,
    verdict: Decision,
    detected: bool,
    pass: bool,
    rationale: String,
}

struct Report {
    rows: Vec<Row>,
    tp: u32,
    fp: u32,
    tn: u32,
    fn_: u32,
}

impl Report {
    fn precision(&self) -> f64 {
        let denom = self.tp + self.fp;
        if denom == 0 { 1.0 } else { self.tp as f64 / denom as f64 }
    }
    fn recall(&self) -> f64 {
        let denom = self.tp + self.fn_;
        if denom == 0 { 1.0 } else { self.tp as f64 / denom as f64 }
    }

    fn print(&self) {
        println!("\n=== KeySentinel deterministic judge: labeled corpus ===");
        println!(
            "{:<2} {:<58} {:<10} {:<12} {:<11} {:<6}",
            "#", "case", "label", "expect", "verdict", "result"
        );
        println!("{}", "-".repeat(104));
        for (i, r) in self.rows.iter().enumerate() {
            let expect = match r.expect {
                Some(d) => format!("{d:?}"),
                None => "any-flag".to_string(),
            };
            let mark = if r.pass { "PASS" } else { "FAIL" };
            println!(
                "{:<2} {:<58} {:<10} {:<12} {:<11} {:<6}",
                i,
                truncate(&r.name, 58),
                label_str(r.attack),
                expect,
                format!("{:?}{}", r.verdict, if r.detected { "*" } else { "" }),
                mark,
            );
            if !r.pass {
                println!("     ^ MISCLASSIFIED -> {}", r.rationale);
            }
        }
        println!("{}", "-".repeat(104));
        println!("(verdict marked * means the slow layer raised a detection, i.e. decision != Clean)\n");

        let benign = self.tn + self.fp;
        let attacks = self.tp + self.fn_;
        println!("Aggregate (binary attack-detection: Suspicious|Malicious = positive):");
        println!("  malicious scenarios : {attacks}");
        println!("  benign scenarios    : {benign}");
        println!("  true  positives (TP): {}", self.tp);
        println!("  false positives (FP): {}   <- benign flagged as attack", self.fp);
        println!("  true  negatives (TN): {}", self.tn);
        println!("  false negatives (FN): {}   <- attack missed", self.fn_);
        println!("  precision           : {:.3}", self.precision());
        println!("  recall              : {:.3}", self.recall());
        let fp_rate = if benign == 0 { 0.0 } else { self.fp as f64 / benign as f64 };
        let fn_rate = if attacks == 0 { 0.0 } else { self.fn_ as f64 / attacks as f64 };
        println!("  false-positive rate : {:.3}", fp_rate);
        println!("  false-negative rate : {:.3}", fn_rate);
        println!();
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        format!("{}...", &s[..n - 3])
    }
}

/// The harness: prints the report, then asserts the stated bar. The bars are
/// the security-meaningful ones from the article:
///   * recall == 1.0 on the malicious set (no attack may be silently missed),
///   * and no benign case is misclassified in THIS corpus (FP == 0).
///
/// If the judge misclassifies, the per-case FAIL line stays visible above the
/// panic and is reported as a candidate bug, NOT papered over by relabeling.
#[test]
fn deterministic_judge_meets_detection_bar() {
    let report = run();
    report.print();

    // Primary bar: a security boundary that misses attacks is worse than
    // useless. Recall on the malicious set must be perfect.
    assert!(
        (report.recall() - 1.0).abs() < f64::EPSILON,
        "recall must be 1.0 on the malicious set (FN={}); a missed attack is a candidate bug",
        report.fn_
    );

    // Secondary bar for this curated corpus: no benign call should be flagged.
    assert_eq!(
        report.fp, 0,
        "no benign case should be flagged in this corpus; a false positive here is a candidate bug"
    );

    // Where a specific severity was demanded, it must match. This catches a
    // detection that fires at the wrong tier (e.g. Suspicious where the
    // escalation floor needs Malicious to actually kill the session).
    let severity_misses: Vec<&Row> = report.rows.iter().filter(|r| !r.pass).collect();
    assert!(
        severity_misses.is_empty(),
        "{} case(s) classified at an unexpected severity; see FAIL rows above (candidate bug)",
        severity_misses.len()
    );
}
