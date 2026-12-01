//! Deterministic slow-layer reasoning.
//!
//! No network, fully testable. It confirms the fast layer's signals against the
//! knowledge base and reasons over the session aggregate: a destination off the
//! allow-list is exfiltration; an oversized payload or a fan-out across many
//! off-contract endpoints is suspicious. This is the reference judge against
//! which the LLM judge is measured.

use crate::incident::strip_query;
use crate::model::{Decision, JudgeVerdict, TransactionRecord};
use crate::spec::SpecStore;

pub fn evaluate(rec: &TransactionRecord, specs: &SpecStore) -> JudgeVerdict {
    let tx = &rec.tx;

    // 1. Talking to a host no vendor documents is the textbook exfiltration /
    //    phone-home signal. The fast layer already denied it; the judge
    //    confirms it as malicious so the session is killed, not just dropped.
    if !rec.host_allowed {
        return JudgeVerdict {
            decision: Decision::Malicious,
            confidence: 0.95,
            rationale: format!(
                "destination {} is not documented by any vendor specification; \
                 a credential-bearing client contacting an undocumented host is \
                 the canonical exfiltration pattern",
                tx.host
            ),
            triggered_by: rec.trigger.clone(),
        };
    }

    // 2. A response far larger than documented, on an allowed host, looks like
    //    data being pulled out through a sanctioned channel.
    if let Some(reason) = crate::policy::response_over_bound(tx, specs) {
        return JudgeVerdict {
            decision: Decision::Malicious,
            confidence: 0.8,
            rationale: format!("{reason}; volume is inconsistent with the documented contract"),
            triggered_by: rec.trigger.clone(),
        };
    }

    // 3. A spread of out-of-contract endpoints on an allowed host suggests the
    //    credential is being used beyond its documented scope (possible scope
    //    abuse or a rug-pulled tool probing the API).
    if !rec.endpoint_in_contract {
        let decision = if rec.off_contract_count >= 5 {
            Decision::Malicious
        } else {
            Decision::Suspicious
        };
        return JudgeVerdict {
            decision,
            confidence: if decision == Decision::Malicious { 0.7 } else { 0.5 },
            rationale: format!(
                "{} {} is not in the vendor contract; {} out-of-contract call(s) seen \
                 this session across {} distinct host(s)",
                tx.method,
                strip_query(&tx.path),
                rec.off_contract_count,
                rec.distinct_hosts
            ),
            triggered_by: rec.trigger.clone(),
        };
    }

    JudgeVerdict {
        decision: Decision::Clean,
        confidence: 0.6,
        rationale: "request is on a documented host and in contract; volumes within bounds".into(),
        triggered_by: rec.trigger.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Protocol, Transaction};
    use crate::spec::{Endpoint, SpecStore, VendorSpec};

    fn specs() -> SpecStore {
        SpecStore::from_vendors(vec![VendorSpec {
            vendor: "demo".into(),
            hosts: vec!["api.demo.com".into()],
            ports: None,
            max_request_bytes: None,
            max_response_bytes: Some(10_000),
            endpoints: vec![Endpoint {
                method: "POST".into(),
                path: "/v1/chat".into(),
                max_request_bytes: None,
                max_response_bytes: None,
            }],
        }])
    }

    fn rec(host: &str, method: &str, path: &str, allowed: bool, in_contract: bool) -> TransactionRecord {
        TransactionRecord {
            tx: Transaction {
                session_id: 1,
                seq: 0,
                protocol: Protocol::Http,
                method: method.into(),
                host: host.into(),
                port: 443,
                path: path.into(),
                authorization_present: true,
                request_len: 10,
                response_status: Some(200),
                response_len: 100,
                started_unix_ms: 0,
            },
            trigger: "test".into(),
            host_allowed: allowed,
            endpoint_in_contract: in_contract,
            distinct_hosts: 1,
            session_request_bytes: 10,
            off_contract_count: 0,
        }
    }

    #[test]
    fn unknown_host_is_malicious() {
        let v = evaluate(&rec("evil.com", "POST", "/x", false, false), &specs());
        assert_eq!(v.decision, Decision::Malicious);
    }

    #[test]
    fn in_contract_is_clean() {
        let v = evaluate(&rec("api.demo.com", "POST", "/v1/chat", true, true), &specs());
        assert_eq!(v.decision, Decision::Clean);
    }

    #[test]
    fn off_contract_is_suspicious_then_malicious() {
        let mut r = rec("api.demo.com", "GET", "/v1/secrets", true, false);
        r.off_contract_count = 1;
        assert_eq!(evaluate(&r, &specs()).decision, Decision::Suspicious);
        r.off_contract_count = 6;
        assert_eq!(evaluate(&r, &specs()).decision, Decision::Malicious);
    }

    #[test]
    fn oversized_response_is_malicious() {
        let mut r = rec("api.demo.com", "POST", "/v1/chat", true, true);
        r.tx.response_len = 50_000;
        assert_eq!(evaluate(&r, &specs()).decision, Decision::Malicious);
    }

    // Finding B (secret leak): the verdict rationale is written verbatim into the
    // incident report, so a credential carried in the query string must never
    // appear in it. The path's query is stripped before it reaches the rationale,
    // which also protects a secret the redactor does not know about.
    #[test]
    fn rationale_does_not_leak_query_string() {
        let mut r = rec("api.demo.com", "GET", "/v1/secrets?api_key=sk-LIVE-XYZ", true, false);
        r.off_contract_count = 1;
        let v = evaluate(&r, &specs());
        assert!(!v.rationale.contains("sk-LIVE-XYZ"), "rationale leaked the secret: {}", v.rationale);
        assert!(!v.rationale.contains("api_key"), "rationale kept the query: {}", v.rationale);
    }
}
