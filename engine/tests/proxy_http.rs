//! Hermetic integration test for the plain-HTTP path of the inspection proxy.
//!
//! No real network, no TLS, no LLM: a tiny in-process TCP backend stands in for
//! the upstream, and the deterministic judge is the only slow layer. The test
//! drives the proxy exactly as a client behind `HTTP_PROXY` would (absolute-form
//! request line) and asserts the two behaviors that matter:
//!   1. an allow-listed destination is forwarded and its response relayed back,
//!   2. an undocumented destination is denied (403), nothing is forwarded, and
//!      an incident report is written.
//!
//! All ports are assigned by the OS (`:0`) and read back; nothing sleeps to
//! synchronize, channels and `await`s carry the ordering.

use keysentinel::config::Config;
use keysentinel::incident::IncidentWriter;
use keysentinel::killswitch::KillSwitch;
use keysentinel::proxy::Proxy;
use keysentinel::redact::Redactor;
use keysentinel::spec::{Endpoint, SpecStore, VendorSpec};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

/// A backend that accepts exactly one connection, reads the request head, and
/// replies with a fixed 200 and a Content-Length body. It reports the bytes it
/// received over a channel so the test can prove a blocked request never
/// reached it. Returns the bound address.
async fn spawn_backend(body: &'static str) -> (std::net::SocketAddr, oneshot::Receiver<usize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();

    tokio::spawn(async move {
        let (mut sock, _) = match listener.accept().await {
            Ok(p) => p,
            Err(_) => {
                let _ = tx.send(0);
                return;
            }
        };
        // Read the request head (up to the blank line).
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            match sock.read(&mut tmp).await {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = sock.write_all(response.as_bytes()).await;
        let _ = sock.flush().await;
        let _ = tx.send(buf.len());
    });

    (addr, rx)
}

/// Build a proxy whose allow-list contains exactly `127.0.0.1`, with incidents
/// written under a unique temp dir. Returns the proxy handle, its kill switch,
/// the judge receiver, and the incidents dir. `allowed_ports` documents the
/// (OS-assigned) backend port so the port allow-list (finding D) permits it; an
/// empty slice leaves the default `[80, 443]`.
fn build_proxy(allowed_ports: &[u16]) -> (Arc<Proxy>, Arc<KillSwitch>, tokio::sync::mpsc::Receiver<keysentinel::model::TransactionRecord>, PathBuf) {
    let ports = if allowed_ports.is_empty() {
        None
    } else {
        Some(allowed_ports.to_vec())
    };
    let specs = Arc::new(SpecStore::from_vendors(vec![VendorSpec {
        vendor: "loopback".into(),
        hosts: vec!["127.0.0.1".into()],
        ports,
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
        "ks-it-{}-{}",
        std::process::id(),
        keysentinel::util::now_unix_ms()
    ));
    let incidents = Arc::new(IncidentWriter::new(&incidents_dir).unwrap());

    let mut cfg = Config::default();
    cfg.listen = "127.0.0.1:0".into();
    cfg.incidents_dir = incidents_dir.clone();
    // No secret in this test; the redactor is empty by design.
    let redactor = Arc::new(Redactor::default());
    let kill = Arc::new(KillSwitch::new());

    let (proxy, judge_rx) = Proxy::new(cfg, specs, redactor, kill.clone(), incidents);
    (proxy, kill, judge_rx, incidents_dir)
}

/// Send one request through the proxy and return `(status_line, full_response)`.
async fn proxy_request(proxy_addr: std::net::SocketAddr, request: &str) -> (String, Vec<u8>) {
    let mut conn = TcpStream::connect(proxy_addr).await.unwrap();
    conn.write_all(request.as_bytes()).await.unwrap();
    conn.flush().await.unwrap();

    let mut resp = Vec::new();
    conn.read_to_end(&mut resp).await.unwrap();
    let status_line = String::from_utf8_lossy(&resp)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    (status_line, resp)
}

#[tokio::test]
async fn allowed_host_is_forwarded_and_response_relayed() {
    let (backend_addr, backend_rx) = spawn_backend("hello-from-backend").await;
    let (proxy, _kill, judge_rx, _dir) = build_proxy(&[backend_addr.port()]);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let serve = tokio::spawn(proxy.clone().serve(listener, judge_rx));

    // Absolute-form request line, exactly as a client behind HTTP_PROXY sends.
    let req = format!(
        "GET http://127.0.0.1:{}/ok HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        backend_addr.port(),
        backend_addr.port()
    );
    let (status, resp) = proxy_request(proxy_addr, &req).await;

    assert!(status.contains("200"), "expected 200, got status line: {status}");
    assert!(
        String::from_utf8_lossy(&resp).contains("hello-from-backend"),
        "the backend body must be relayed back to the client"
    );

    // The backend must have actually received bytes.
    let received = backend_rx.await.unwrap();
    assert!(received > 0, "the allowed request must reach the backend");

    serve.abort();
}

#[tokio::test]
async fn undocumented_host_is_blocked_and_an_incident_is_written() {
    // A backend the proxy is NOT allowed to reach. It must never be contacted.
    let (backend_addr, backend_rx) = spawn_backend("must-not-be-sent").await;
    let (proxy, _kill, judge_rx, incidents_dir) = build_proxy(&[backend_addr.port()]);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let serve = tokio::spawn(proxy.clone().serve(listener, judge_rx));

    // Target a hostname NOT in the allow-list (the allow-list holds 127.0.0.1).
    let req = format!(
        "GET http://not-allowed.example:{}/ok HTTP/1.1\r\nHost: not-allowed.example\r\nConnection: close\r\n\r\n",
        backend_addr.port()
    );
    let (status, _resp) = proxy_request(proxy_addr, &req).await;
    assert!(status.contains("403"), "undocumented host must be denied with 403, got: {status}");

    // Nothing should have been forwarded: the backend never accepted a conn.
    // We assert this by confirming the backend channel does not deliver a
    // positive byte count before a short, bounded window.
    let forwarded = tokio::time::timeout(std::time::Duration::from_millis(200), backend_rx).await;
    match forwarded {
        Err(_) => {} // timeout: backend never received a connection, as required
        Ok(Ok(n)) => assert_eq!(n, 0, "blocked request must not reach the backend"),
        Ok(Err(_)) => {} // sender dropped without sending: also fine
    }

    // An incident report for the block must have been written.
    let mut found_block = false;
    for entry in std::fs::read_dir(&incidents_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().map(|e| e == "json").unwrap_or(false) {
            let text = std::fs::read_to_string(&path).unwrap();
            // Secret material must never appear in an incident.
            assert!(!text.to_lowercase().contains("authorization"));
            if text.contains("\"action\": \"blocked\"") && text.contains("not-allowed.example") {
                found_block = true;
            }
        }
    }
    assert!(found_block, "a 'blocked' incident naming the undocumented host must be written");

    serve.abort();
    let _ = std::fs::remove_dir_all(&incidents_dir);
}
