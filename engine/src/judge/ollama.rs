//! LLM slow-layer reasoning over an Ollama / OpenAI-compatible chat endpoint.
//!
//! The model receives the vendor's documented contract and the observed
//! transaction, and must answer with a structured verdict. The call is made off
//! the hot path; a configured timeout bounds it. If the endpoint is
//! unreachable the judge fails *open* (returns Clean) so a judge outage never
//! breaks the protected workload, and logs a warning. This is a deliberate
//! availability-over-strictness choice for the MVP.

use crate::model::{Decision, JudgeVerdict, TransactionRecord};
use crate::spec::SpecStore;
use serde::Deserialize;
use std::time::Duration;

pub struct OllamaJudge {
    url: String,
    model: String,
    client: reqwest::Client,
}

#[derive(Deserialize)]
struct ChatResponse {
    message: ChatMessage,
}

#[derive(Deserialize)]
struct ChatMessage {
    content: String,
}

#[derive(Deserialize)]
struct ModelVerdict {
    decision: String,
    #[serde(default)]
    confidence: f32,
    #[serde(default)]
    rationale: String,
}

impl OllamaJudge {
    /// Build a judge against `url`/`model` with `timeout_secs` as the per-call
    /// HTTP timeout. A capable model's *first* call also pays its load cost, so
    /// callers should size this above that (the config default is 120s).
    pub fn new(url: &str, model: &str, timeout_secs: u64) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_secs))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            url: url.trim_end_matches('/').to_string(),
            model: model.to_string(),
            client,
        }
    }

    fn system_prompt() -> &'static str {
        "You are a security inspector for API credentials. You are given the documented \
         contract of a vendor API (its allowed hosts and endpoints) and a single observed \
         request made by code that holds a credential for that vendor. Decide whether the \
         observed behavior is consistent with the documented contract. Reply with ONLY a \
         JSON object: {\"decision\": \"clean\"|\"suspicious\"|\"malicious\", \"confidence\": \
         0.0-1.0, \"rationale\": \"one sentence\"}. Treat any contact with an undocumented \
         host, any exfiltration-sized payload, or any use beyond the documented scope as \
         suspicious or malicious."
    }

    fn user_prompt(rec: &TransactionRecord, specs: &SpecStore) -> String {
        let tx = &rec.tx;
        let contract = match specs.vendor_for_host(&tx.host) {
            Some(v) => serde_json::to_string(&serde_json::json!({
                "vendor": v.vendor,
                "hosts": v.hosts,
                "endpoints": v.endpoints.iter().map(|e| format!("{} {}", e.method, e.path)).collect::<Vec<_>>(),
            }))
            .unwrap_or_else(|_| "{}".into()),
            None => "{\"note\":\"host is not documented by any vendor specification\"}".into(),
        };
        format!(
            "Documented contract:\n{contract}\n\nObserved request:\n{}\n\nSession context: {} distinct host(s), {} out-of-contract call(s), {} request bytes so far.",
            serde_json::to_string(&serde_json::json!({
                "method": tx.method,
                "host": tx.host,
                "port": tx.port,
                "path": crate::incident::strip_query(&tx.path),
                "request_bytes": tx.request_len,
                "response_status": tx.response_status,
                "response_bytes": tx.response_len,
                "host_allowed": rec.host_allowed,
                "endpoint_in_contract": rec.endpoint_in_contract,
            }))
            .unwrap_or_else(|_| "{}".into()),
            rec.distinct_hosts,
            rec.off_contract_count,
            rec.session_request_bytes,
        )
    }

    pub async fn evaluate(&self, rec: &TransactionRecord, specs: &SpecStore) -> JudgeVerdict {
        let body = serde_json::json!({
            "model": self.model,
            "stream": false,
            "format": "json",
            // The judge needs only the structured verdict, not a chain-of-thought
            // trace: the rationale is the JSON `rationale` field. Disabling
            // thinking keeps the call off the hot path *fast* (an order of
            // magnitude on a reasoning model such as gemma) and is ignored by
            // models that do not support it.
            "think": false,
            "options": { "temperature": 0 },
            "messages": [
                { "role": "system", "content": Self::system_prompt() },
                { "role": "user", "content": Self::user_prompt(rec, specs) },
            ],
        });

        let endpoint = format!("{}/api/chat", self.url);
        match self.call(&endpoint, &body).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "LLM judge unavailable; failing open (Clean)");
                JudgeVerdict {
                    decision: Decision::Clean,
                    confidence: 0.0,
                    rationale: format!("LLM judge unavailable, failed open: {e}"),
                    triggered_by: rec.trigger.clone(),
                }
            }
        }
    }

    async fn call(&self, endpoint: &str, body: &serde_json::Value) -> anyhow::Result<JudgeVerdict> {
        let resp = self
            .client
            .post(endpoint)
            .json(body)
            .send()
            .await?
            .error_for_status()?;
        let chat: ChatResponse = resp.json().await?;
        let parsed: ModelVerdict = serde_json::from_str(chat.message.content.trim())?;
        let decision = match parsed.decision.to_ascii_lowercase().as_str() {
            "malicious" => Decision::Malicious,
            "suspicious" => Decision::Suspicious,
            _ => Decision::Clean,
        };
        Ok(JudgeVerdict {
            decision,
            confidence: parsed.confidence.clamp(0.0, 1.0),
            rationale: if parsed.rationale.is_empty() {
                "LLM verdict".into()
            } else {
                parsed.rationale
            },
            triggered_by: "llm".into(),
        })
    }
}
