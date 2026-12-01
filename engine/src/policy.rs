//! The fast, deterministic, in-the-hot-path layer.
//!
//! Runs on 100% of traffic in microseconds. It answers three questions from
//! the knowledge base: is the destination on the allow-list, is the payload
//! within documented bounds, and is the method/endpoint in contract.

use crate::config::Config;
use crate::incident::strip_query;
use crate::model::{FastVerdict, Transaction};
use crate::spec::SpecStore;

/// The documented request-size bound that applies to this request, if the
/// knowledge base documents one. The most specific documented limit wins
/// (endpoint over vendor).
pub fn request_bound(
    method: &str,
    host: &str,
    path: &str,
    specs: &SpecStore,
) -> Option<usize> {
    let vendor = specs.vendor_for_host(host)?;
    vendor
        .match_endpoint(method, path)
        .and_then(|e| e.max_request_bytes)
        .or(vendor.max_request_bytes)
}

/// Evaluate a request *before* it is forwarded. `request_len` on the
/// transaction is the declared body size (Content-Length), 0 if unknown.
pub fn evaluate_request(tx: &Transaction, specs: &SpecStore, _cfg: &Config) -> FastVerdict {
    let vendor = match specs.vendor_for_host(&tx.host) {
        None => {
            return FastVerdict::Deny {
                reason: format!(
                    "destination {} is not in any vendor allow-list",
                    tx.host
                ),
            }
        }
        Some(v) => v,
    };

    // Fail closed on an undocumented port even when the host is allow-listed:
    // an allowed host on a port the vendor does not document (e.g. host:4444)
    // is treated as out of bounds, not waved through.
    if !vendor.port_allowed(tx.port) {
        return FastVerdict::Deny {
            reason: format!(
                "port {} on {} is not in {}'s documented ports",
                tx.port, tx.host, vendor.vendor
            ),
        };
    }

    let endpoint = vendor.match_endpoint(&tx.method, &tx.path);

    // Payload bound: the most specific documented limit wins (endpoint over
    // vendor). Same rule as `request_bound`, which the hot path also applies
    // once the body has actually been read.
    let max_request = request_bound(&tx.method, &tx.host, &tx.path, specs);
    if let Some(limit) = max_request {
        if tx.request_len > limit {
            return FastVerdict::Deny {
                reason: format!(
                    "request body {} bytes exceeds documented bound {} for {}",
                    tx.request_len, limit, tx.host
                ),
            };
        }
    }

    match endpoint {
        Some(_) => FastVerdict::Allow,
        None => FastVerdict::Ambiguous {
            reason: format!(
                "{} {} is on an allowed host but not in {}'s documented contract",
                tx.method,
                strip_query(&tx.path),
                vendor.vendor
            ),
        },
    }
}

/// Whether an already-allowed response is itself over a documented bound. Used
/// after the response head is read; the slow layer reasons about the rest.
pub fn response_over_bound(tx: &Transaction, specs: &SpecStore) -> Option<String> {
    let vendor = specs.vendor_for_host(&tx.host)?;
    let max_response = vendor
        .match_endpoint(&tx.method, &tx.path)
        .and_then(|e| e.max_response_bytes)
        .or(vendor.max_response_bytes)?;
    if tx.response_len > max_response {
        Some(format!(
            "response {} bytes exceeds documented bound {} for {} {}",
            tx.response_len,
            max_response,
            tx.method,
            strip_query(&tx.path)
        ))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::{Endpoint, VendorSpec};

    fn store() -> SpecStore {
        SpecStore::from_vendors(vec![VendorSpec {
            vendor: "demo".into(),
            hosts: vec!["api.demo.com".into()],
            ports: None,
            max_request_bytes: Some(1000),
            max_response_bytes: Some(10_000),
            endpoints: vec![Endpoint {
                method: "POST".into(),
                path: "/v1/chat".into(),
                max_request_bytes: Some(500),
                max_response_bytes: None,
            }],
        }])
    }

    fn tx(host: &str, method: &str, path: &str, req_len: usize) -> Transaction {
        Transaction {
            session_id: 1,
            seq: 0,
            protocol: crate::model::Protocol::Http,
            method: method.into(),
            host: host.into(),
            port: 80,
            path: path.into(),
            authorization_present: false,
            request_len: req_len,
            response_status: None,
            response_len: 0,
            started_unix_ms: 0,
        }
    }

    #[test]
    fn unknown_host_is_denied() {
        let s = store();
        let v = evaluate_request(&tx("evil.com", "GET", "/", 0), &s, &Config::default());
        assert!(matches!(v, FastVerdict::Deny { .. }));
    }

    #[test]
    fn in_contract_is_allowed() {
        let s = store();
        let v = evaluate_request(&tx("api.demo.com", "POST", "/v1/chat", 10), &s, &Config::default());
        assert_eq!(v, FastVerdict::Allow);
    }

    #[test]
    fn allowed_host_unknown_endpoint_is_ambiguous() {
        let s = store();
        let v = evaluate_request(&tx("api.demo.com", "GET", "/v1/secrets", 0), &s, &Config::default());
        assert!(matches!(v, FastVerdict::Ambiguous { .. }));
    }

    #[test]
    fn endpoint_specific_bound_wins() {
        let s = store();
        // 600 is under the vendor bound (1000) but over the endpoint bound (500).
        let v = evaluate_request(&tx("api.demo.com", "POST", "/v1/chat", 600), &s, &Config::default());
        assert!(matches!(v, FastVerdict::Deny { .. }));
    }

    // Finding D (port bypass): an allowed host reached on a port the vendor
    // does not document is denied by the fast layer (fail-closed), even though
    // the host itself is on the allow-list and the endpoint is in contract.
    #[test]
    fn allowed_host_undocumented_port_is_denied() {
        let s = store();
        let mut t = tx("api.demo.com", "POST", "/v1/chat", 10);
        t.port = 4444; // not 80 or 443
        let v = evaluate_request(&t, &s, &Config::default());
        assert!(
            matches!(v, FastVerdict::Deny { ref reason } if reason.contains("port 4444")),
            "an undocumented port must be denied, got: {v:?}"
        );
    }

    #[test]
    fn response_bound_detected() {
        let s = store();
        let mut t = tx("api.demo.com", "POST", "/v1/chat", 10);
        t.response_len = 20_000;
        assert!(response_over_bound(&t, &s).is_some());
    }

    // Finding B (secret leak): a credential carried in the query string must not
    // survive into the human-readable reasons, since those reasons flow into the
    // judge trigger and the incident report. The query is stripped at the source.
    #[test]
    fn reasons_do_not_leak_query_string() {
        let s = store();

        // Ambiguous reason (allowed host, off-contract endpoint).
        let t = tx("api.demo.com", "GET", "/v1/secrets?token=sk-LEAK-1", 0);
        match evaluate_request(&t, &s, &Config::default()) {
            FastVerdict::Ambiguous { reason } => {
                assert!(!reason.contains("sk-LEAK-1"), "ambiguous reason leaked: {reason}");
                assert!(!reason.contains("token="), "ambiguous reason kept the query: {reason}");
            }
            other => panic!("expected ambiguous, got {other:?}"),
        }

        // Oversized-response reason.
        let mut t2 = tx("api.demo.com", "POST", "/v1/chat?token=sk-LEAK-2", 10);
        t2.response_len = 50_000;
        let reason = response_over_bound(&t2, &s).expect("should be over bound");
        assert!(!reason.contains("sk-LEAK-2"), "response reason leaked: {reason}");
    }
}
