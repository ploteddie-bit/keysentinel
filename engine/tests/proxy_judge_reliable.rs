//! Finding C: a high-severity fast-deny must reliably reach the slow layer.
//!
//! A denied/undocumented-host transaction is mirrored to the judge with a
//! reliable enqueue (`send().await`), not the lossy `try_send` used for
//! low-severity samples. The deterministic judge rates an undocumented host as
//! malicious and escalates to a kill, so the proof that the fast-deny reached
//! the slow layer is the appearance of a `killed` incident written by the judge
//! worker (not just the fast layer's `blocked` incident).
//!
//! Same hermetic style as the other proxy tests: OS-assigned ports, the
//! deterministic judge as the only slow layer, no real network or TLS, and no
//! sleeps used as synchronization (we poll the incidents dir with a bounded
//! deadline because the judge runs on a separate task).

use keysentinel::config::Config;
use keysentinel::incident::IncidentWriter;
use keysentinel::killswitch::KillSwitch;
use keysentinel::proxy::Proxy;
use keysentinel::redact::Redactor;
use keysentinel::spec::{Endpoint, SpecStore, VendorSpec};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn build_proxy() -> (
    Arc<Proxy>,
    Arc<KillSwitch>,
    tokio::sync::mpsc::Receiver<keysentinel::model::TransactionRecord>,
    PathBuf,
) {
    // Allow-list holds exactly 127.0.0.1; any other host is a fast-deny.
    let specs = Arc::new(SpecStore::from_vendors(vec![VendorSpec {
        vendor: "loopback".into(),
        hosts: vec!["127.0.0.1".into()],
        ports: None,
        max_request_bytes: None,
        max_response_bytes: None,
        endpoints: vec![Endpoint {
            method: "GET".into(),
            path: "/ok".into(),
            max_request_bytes: None,
            max_response_bytes: None,
        }],
    }]));

    let incidents_dir = std::env::temp_dir().join(format!(
        "ks-judge-{}-{}",
        std::process::id(),
        keysentinel::util::now_unix_ms()
    ));
    let incidents = Arc::new(IncidentWriter::new(&incidents_dir).unwrap());

    let cfg = Config {
        listen: "127.0.0.1:0".into(),
        incidents_dir: incidents_dir.clone(),
        ..Default::default()
    };
    // Deterministic judge (the default), escalate on malicious (the default).
    let redactor = Arc::new(Redactor::default());
    let kill = Arc::new(KillSwitch::new());

    let (proxy, judge_rx) = Proxy::new(cfg, specs, redactor, kill.clone(), incidents);
    (proxy, kill, judge_rx, incidents_dir)
}

async fn proxy_request(proxy_addr: std::net::SocketAddr, request: &str) -> String {
    let mut conn = TcpStream::connect(proxy_addr).await.unwrap();
    conn.write_all(request.as_bytes()).await.unwrap();
    conn.flush().await.unwrap();
    let mut resp = Vec::new();
    conn.read_to_end(&mut resp).await.unwrap();
    String::from_utf8_lossy(&resp).lines().next().unwrap_or("").to_string()
}

/// Wait until an incident file with `action: "killed"` exists, or the deadline
/// passes. Returns true if such an incident was found.
async fn killed_incident_written(dir: &std::path::Path, within: Duration) -> bool {
    let deadline = std::time::Instant::now() + within;
    loop {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().map(|e| e == "json").unwrap_or(false) {
                    if let Ok(text) = std::fs::read_to_string(&path) {
                        // Secret material must never appear in any incident.
                        assert!(!text.to_lowercase().contains("authorization"));
                        if text.contains("\"action\": \"killed\"") {
                            return true;
                        }
                    }
                }
            }
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn denied_host_reliably_reaches_the_judge_and_is_escalated() {
    let (proxy, kill, judge_rx, incidents_dir) = build_proxy();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let serve = tokio::spawn(proxy.clone().serve(listener, judge_rx));

    // An undocumented host: fast-denied (403) in the hot path AND mirrored to
    // the judge via the reliable path.
    let req = "GET http://evil.example:80/steal HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n";
    let status = proxy_request(proxy_addr, req).await;
    assert!(status.contains("403"), "undocumented host must be denied, got: {status}");

    // The deterministic judge rates the undocumented host as malicious and
    // escalates: a `killed` incident is the proof the fast-deny reached the
    // slow layer (the reliable enqueue, finding C). The judge runs on a
    // separate task, so we poll with a generous, bounded deadline.
    let escalated = killed_incident_written(&incidents_dir, Duration::from_secs(5)).await;
    assert!(
        escalated,
        "the denied transaction must reach the judge and produce a 'killed' incident"
    );
    // The kill switch must have fired as a result.
    assert!(kill.is_killed(), "the judge escalation must have fired the kill switch");

    serve.abort();
    let _ = std::fs::remove_dir_all(&incidents_dir);
}
