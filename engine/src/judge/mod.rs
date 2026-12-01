//! The slow layer: a reasoning judge that runs *beside* the hot path.
//!
//! It consumes a mirror of the stream and, free of latency pressure, decides
//! whether the observed behavior is coherent with the vendor specification. A
//! verdict at or above the configured severity floor fires the kill switch.
//!
//! Two implementations ship: a deterministic reasoner (no network, the
//! default), and an LLM reasoner reached over an Ollama / OpenAI-compatible
//! endpoint (the `llm` feature). The boundary is the same; only the brain
//! differs, exactly as the architecture intends.

mod deterministic;
#[cfg(feature = "llm")]
mod ollama;

use crate::config::{JudgeConfig, JudgeKind};
use crate::model::{Decision, JudgeVerdict, TransactionRecord};
use crate::spec::SpecStore;

pub enum Judge {
    /// No reasoning layer; fast rules only.
    Noop,
    /// Deterministic spec-and-aggregate reasoning.
    Deterministic,
    #[cfg(feature = "llm")]
    Ollama(ollama::OllamaJudge),
}

impl Judge {
    pub fn from_config(cfg: &JudgeConfig) -> Self {
        match cfg.kind {
            JudgeKind::None => Judge::Noop,
            JudgeKind::Deterministic => Judge::Deterministic,
            #[cfg(feature = "llm")]
            JudgeKind::Ollama => Judge::Ollama(ollama::OllamaJudge::new(
                &cfg.url,
                &cfg.model,
                cfg.request_timeout_secs,
            )),
            #[cfg(not(feature = "llm"))]
            JudgeKind::Ollama => {
                tracing::warn!(
                    "judge.kind = ollama but this binary was built without the `llm` feature; \
                     falling back to the deterministic judge"
                );
                Judge::Deterministic
            }
        }
    }

    /// Attach the process-wide secret redactor to the slow layer. The LLM judge
    /// filters everything it is told through it, so no known secret (the
    /// injected credential above all) can leave the process inside a prompt.
    pub fn with_redactor(self, redactor: &crate::redact::Redactor) -> Self {
        match self {
            #[cfg(feature = "llm")]
            Judge::Ollama(j) => Judge::Ollama(j.with_redactor(redactor.clone())),
            other => other,
        }
    }

    /// Choose what the slow layer does when its backend cannot be reached.
    /// Fail closed by default; `Suspicious` degrades instead of terminating
    /// the session.
    pub fn with_unavailable_policy(self, on_unavailable: crate::config::OnUnavailable) -> Self {
        match self {
            #[cfg(feature = "llm")]
            Judge::Ollama(j) => Judge::Ollama(j.with_unavailable_policy(on_unavailable)),
            other => other,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Judge::Noop => "none",
            Judge::Deterministic => "deterministic",
            #[cfg(feature = "llm")]
            Judge::Ollama(_) => "ollama",
        }
    }

    pub async fn evaluate(&self, rec: &TransactionRecord, specs: &SpecStore) -> JudgeVerdict {
        match self {
            Judge::Noop => JudgeVerdict {
                decision: Decision::Clean,
                confidence: 0.0,
                rationale: "no slow-layer judge configured".into(),
                triggered_by: rec.trigger.clone(),
            },
            Judge::Deterministic => deterministic::evaluate(rec, specs),
            #[cfg(feature = "llm")]
            Judge::Ollama(j) => j.evaluate(rec, specs).await,
        }
    }
}
