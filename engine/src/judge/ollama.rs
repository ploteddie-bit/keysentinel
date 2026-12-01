//! LLM slow-layer reasoning over an Ollama / OpenAI-compatible chat endpoint.
//!
//! The model receives the vendor's documented contract and the observed
//! transaction, and must answer with a structured verdict. The call is made off
//! the hot path; a configured timeout bounds it. If the endpoint is
//! unreachable the judge fails *closed*: an unjudged request is not a request
//! that passed, so the session is treated as hostile and terminated, and the
//! outage is logged at ERROR. `[judge].on_unavailable = "suspicious"` relaxes
//! this to a degradation without session termination.

use crate::config::OnUnavailable;
use crate::model::{Decision, JudgeVerdict, TransactionRecord};
use crate::spec::SpecStore;
use serde::Deserialize;
use std::time::Duration;

pub struct OllamaJudge {
    url: String,
    model: String,
    client: reqwest::Client,
    /// Secrets known to this process. Everything the judge is told goes through
    /// this redactor first: the request path is part of the prompt, and a
    /// credential must never reach the judge endpoint in clear text.
    redactor: crate::redact::Redactor,
    /// What to do when the backend cannot be reached. Fail closed by default.
    on_unavailable: OnUnavailable,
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
            redactor: crate::redact::Redactor::default(),
            on_unavailable: OnUnavailable::default(),
        }
    }

    /// Choose what happens when the judge backend is unreachable. Fail closed
    /// by default; `Suspicious` degrades instead of terminating the session.
    pub fn with_unavailable_policy(mut self, on_unavailable: OnUnavailable) -> Self {
        self.on_unavailable = on_unavailable;
        self
    }

    /// Attach the process-wide secret redactor. Anything the judge is told is
    /// filtered through it before it leaves the process.
    pub fn with_redactor(mut self, redactor: crate::redact::Redactor) -> Self {
        self.redactor = redactor;
        self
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

    fn user_prompt(&self, rec: &TransactionRecord, specs: &SpecStore) -> String {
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
                "path": self.redactor.redact(crate::incident::strip_query(&tx.path)),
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
                { "role": "user", "content": self.user_prompt(rec, specs) },
            ],
        });

        let endpoint = format!("{}/api/chat", self.url);
        match self.call(&endpoint, &body).await {
            Ok(v) => v,
            Err(e) => {
                // Fail closed: a request that could not be judged is not a
                // request that passed. The rationale says why, so the incident
                // report tells a judge outage apart from an attack.
                let decision = match self.on_unavailable {
                    OnUnavailable::Malicious => Decision::Malicious,
                    OnUnavailable::Suspicious => Decision::Suspicious,
                };
                tracing::error!(
                    error = %e,
                    decision = ?decision,
                    "LLM judge unavailable; failing closed"
                );
                JudgeVerdict {
                    decision,
                    confidence: 0.0,
                    rationale: format!("LLM judge unavailable, failing closed: {e}"),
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

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::model::{Protocol, Transaction};

        fn record(path: &str) -> TransactionRecord {
            TransactionRecord {
                tx: Transaction {
                    session_id: 1,
                    seq: 0,
                    protocol: Protocol::Http,
                    method: "GET".into(),
                    host: "api.example.com".into(),
                    port: 443,
                    path: path.into(),
                    authorization_present: false,
                    request_len: 10,
                    response_status: Some(200),
                    response_len: 100,
                    started_unix_ms: 0,
                },
                trigger: "test".into(),
                host_allowed: true,
                endpoint_in_contract: true,
                distinct_hosts: 1,
                session_request_bytes: 10,
                off_contract_count: 0,
            }
        }

        /// The injected credential must never reach the judge endpoint in clear
        /// text, not even inside the request path.
        #[test]
        fn judge_prompt_never_carries_a_known_secret() {
            let judge = OllamaJudge::new("http://127.0.0.1:1", "m", 1)
                .with_redactor(crate::redact::Redactor::new(["sk-SECRET-VALUE-123"]));
            let prompt = judge.user_prompt(
                &record("/v1/files/sk-SECRET-VALUE-123/content"),
                &SpecStore::default(),
            );
            assert!(
                !prompt.contains("sk-SECRET-VALUE-123"),
                "the secret reached the judge prompt: {prompt}"
            );
            assert!(
                prompt.contains("[redacted:sha256:"),
                "the secret should have been replaced by its fingerprint: {prompt}"
            );
        }

        /// Fail closed: a judge that cannot be reached must never report a
        /// clean verdict. An unjudged request is not a request that passed.
        #[tokio::test]
        async fn an_unreachable_judge_fails_closed() {
            // Port 1 is closed: the call fails immediately, without leaving
            // the loopback interface.
            let judge = OllamaJudge::new("http://127.0.0.1:1", "m", 1);
            let verdict = judge
                .evaluate(&record("/v1/models"), &SpecStore::default())
                .await;
            assert_ne!(
                verdict.decision,
                Decision::Clean,
                "an unreachable judge must not report a clean verdict"
            );
            assert_eq!(
                verdict.decision,
                Decision::Malicious,
                "fail closed means the session is treated as hostile"
            );
            assert!(
                verdict.rationale.contains("failing closed"),
                "the rationale must say the judge was unavailable: {}",
                verdict.rationale
            );
        }

        /// The operator can relax the fail-closed policy to a degradation.
        #[tokio::test]
        async fn an_unreachable_judge_can_degrade_to_suspicious() {
            let judge = OllamaJudge::new("http://127.0.0.1:1", "m", 1)
                .with_unavailable_policy(OnUnavailable::Suspicious);
            let verdict = judge
                .evaluate(&record("/v1/models"), &SpecStore::default())
                .await;
            assert_eq!(verdict.decision, Decision::Suspicious);
        }

        /// Without a redactor the path is passed through unchanged: the
        /// deterministic judge never leaves the process, and the operator
        /// attaches the redactor when an LLM judge is configured.
        #[test]
        fn judge_prompt_without_a_redactor_keeps_the_path() {
            let judge = OllamaJudge::new("http://127.0.0.1:1", "m", 1);
            let prompt = judge.user_prompt(
                &record("/v1/files/abc/content"),
                &SpecStore::default(),
            );
            assert!(prompt.contains("/v1/files/abc/content"));
        }
    }
