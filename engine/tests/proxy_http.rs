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

use keysentinel::config::{Config, JudgeKind};
use keysentinel::incident::IncidentWriter;
use keysentinel::killswitch::KillSwitch;
use keysentinel::proxy::Proxy;
use keysentinel::redact::Redactor;
use keysentinel::spec::{Endpoint, SpecStore, VendorSpec};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

/// One incidents directory per test. Two tests that start within the same
/// millisecond used to share the same directory, so one test removing it
/// could make another fail to find its own report.
static INCIDENTS_SEQ: AtomicU64 = AtomicU64::new(0);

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
fn build_proxy(
    allowed_ports: &[u16],
    bounded: Option<usize>,
) -> (Arc<Proxy>, Arc<KillSwitch>, tokio::sync::mpsc::Receiver<keysentinel::model::TransactionRecord>, PathBuf) {
    build_proxy_with(allowed_ports, bounded, |_| {})
}

/// Same, with a hook to tune the configuration before the proxy is built.
fn build_proxy_with(
    allowed_ports: &[u16],
    bounded: Option<usize>,
    tune: impl FnOnce(&mut Config),
) -> (Arc<Proxy>, Arc<KillSwitch>, tokio::sync::mpsc::Receiver<keysentinel::model::TransactionRecord>, PathBuf) {
    let ports = if allowed_ports.is_empty() {
        None
    } else {
        Some(allowed_ports.to_vec())
    };
    let mut endpoints = vec![Endpoint {
        method: "GET".into(),
        path: "/ok".into(),
        max_request_bytes: None,
        max_response_bytes: None,
    }];
    if let Some(limit) = bounded {
        endpoints.push(Endpoint {
            method: "POST".into(),
            path: "/bounded".into(),
            max_request_bytes: Some(limit),
            max_response_bytes: None,
        });
    }
    let specs = Arc::new(SpecStore::from_vendors(vec![VendorSpec {
        vendor: "loopback".into(),
        hosts: vec!["127.0.0.1".into()],
        ports,
        max_request_bytes: None,
        max_response_bytes: None,
        endpoints,
    }]));

    let incidents_dir = std::env::temp_dir().join(format!(
        "ks-it-{}-{}-{}",
        std::process::id(),
        keysentinel::util::now_unix_ms(),
        INCIDENTS_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let incidents = Arc::new(IncidentWriter::new(&incidents_dir).unwrap());

    let mut cfg = Config {
        listen: "127.0.0.1:0".into(),
        incidents_dir: incidents_dir.clone(),
        ..Default::default()
    };
    tune(&mut cfg);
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
    let (proxy, _kill, judge_rx, _dir) = build_proxy(&[backend_addr.port()], None);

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
    let (proxy, _kill, judge_rx, incidents_dir) = build_proxy(&[backend_addr.port()], None);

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

    // An incident report for the block must have been written. The proxy
    // sends the refusal to the cell just before writing the report, so the
    // file may not be on disk yet: wait for it, with a bound, instead of
    // assuming it is.
    let mut found_block = false;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while !found_block && tokio::time::Instant::now() < deadline {
        if let Ok(entries) = std::fs::read_dir(&incidents_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().map(|e| e == "json").unwrap_or(false) {
                    let text = std::fs::read_to_string(&path).unwrap();
                    // Secret material must never appear in an incident.
                    assert!(!text.to_lowercase().contains("authorization"));
                    if text.contains("\"action\": \"blocked\"") && text.contains("not-allowed.example") {
                        found_block = true;
                    }
                }
            }
        }
        if !found_block {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }
    assert!(found_block, "a 'blocked' incident naming the undocumented host must be written");

    serve.abort();
    let _ = std::fs::remove_dir_all(&incidents_dir);
}

/// A chunked body carries no Content-Length, so the fast layer could only see
/// a zero-length request: the documented bound must be applied to the bytes
/// actually read.
#[tokio::test]
async fn chunked_body_over_the_documented_bound_is_blocked() {
    let (backend_addr, backend_rx) = spawn_backend("must-not-be-sent").await;
    let (proxy, _kill, judge_rx, _dir) = build_proxy(&[backend_addr.port()], Some(16));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let serve = tokio::spawn(proxy.clone().serve(listener, judge_rx));

    let body = "x".repeat(100);
    let req = format!(
        "POST http://127.0.0.1:{}/bounded HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\
         Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        backend_addr.port(),
        backend_addr.port(),
        body.len(),
        body
    );
    let (status, resp) = proxy_request(proxy_addr, &req).await;
    assert!(
        status.contains("403"),
        "a chunked body over the documented bound must be denied, got: {status}"
    );
    assert!(
        String::from_utf8_lossy(&resp).contains("exceeds documented bound"),
        "the refusal must name the documented bound, got: {}",
        String::from_utf8_lossy(&resp)
    );

    // Nothing must have reached the backend.
    let forwarded = tokio::time::timeout(std::time::Duration::from_millis(200), backend_rx).await;
    match forwarded {
        Err(_) => {}
        Ok(Ok(n)) => assert_eq!(n, 0, "the oversized request must not reach the backend"),
        Ok(Err(_)) => {}
    }

    serve.abort();
}

/// A chunked body under the documented bound is forwarded: the bound must not
/// become a blanket refusal.
#[tokio::test]
async fn chunked_body_under_the_documented_bound_is_forwarded() {
    let (backend_addr, backend_rx) = spawn_backend("forwarded-ok").await;
    let (proxy, _kill, judge_rx, _dir) = build_proxy(&[backend_addr.port()], Some(64));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let serve = tokio::spawn(proxy.clone().serve(listener, judge_rx));

    let body = "x".repeat(8);
    let req = format!(
        "POST http://127.0.0.1:{}/bounded HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\
         Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        backend_addr.port(),
        backend_addr.port(),
        body.len(),
        body
    );
    let (status, resp) = proxy_request(proxy_addr, &req).await;
    assert!(status.contains("200"), "expected 200, got: {status}");
    assert!(String::from_utf8_lossy(&resp).contains("forwarded-ok"));

    let received = backend_rx.await.unwrap();
    assert!(received > 0, "the request must reach the backend");

    serve.abort();
}

/// A client that sends `Expect: 100-continue` waits for the interim reply
/// before sending its body: the proxy must produce it, or the exchange
/// deadlocks until the client timeout.
#[tokio::test]
async fn expect_100_continue_is_answered() {
    let (backend_addr, backend_rx) = spawn_backend("ok-body").await;
    let (proxy, _kill, judge_rx, _dir) = build_proxy(&[backend_addr.port()], None);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let serve = tokio::spawn(proxy.clone().serve(listener, judge_rx));

    let mut conn = TcpStream::connect(proxy_addr).await.unwrap();
    let head = format!(
        "POST http://127.0.0.1:{}/ok HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\
         Expect: 100-continue\r\nContent-Length: 5\r\nConnection: close\r\n\r\n",
        backend_addr.port(),
        backend_addr.port()
    );
    conn.write_all(head.as_bytes()).await.unwrap();
    conn.flush().await.unwrap();

    // The interim reply must arrive before the body is sent.
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let n = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        conn.read(&mut tmp),
    )
    .await
    .expect("the proxy must answer Expect: 100-continue within 5 s")
    .unwrap();
    assert!(n > 0, "the proxy closed the connection without answering Expect");
    buf.extend_from_slice(&tmp[..n]);
    assert!(
        String::from_utf8_lossy(&buf).contains("100 Continue"),
        "the proxy must send the interim reply, got: {}",
        String::from_utf8_lossy(&buf)
    );

    // Now send the body and read the final response.
    conn.write_all(b"hello").await.unwrap();
    conn.flush().await.unwrap();
    let mut rest = Vec::new();
    conn.read_to_end(&mut rest).await.unwrap();
    let all = String::from_utf8_lossy(&buf).to_string() + &String::from_utf8_lossy(&rest);
    assert!(all.contains("200 OK"), "the exchange must complete, got: {all}");
    assert!(all.contains("ok-body"), "the response body must be relayed");

    let received = backend_rx.await.unwrap();
    assert!(received > 0, "the request must reach the backend");

    serve.abort();
}

/// Fail closed: when the slow layer cannot judge, the request is refused and
/// the session is terminated. An unjudged request is not a request that passed.
#[tokio::test]
async fn an_unavailable_judge_refuses_the_request_and_kills_the_session() {
    let (backend_addr, backend_rx) = spawn_backend("must-not-be-sent").await;
    let (proxy, kill, judge_rx, _dir) = build_proxy_with(
        &[backend_addr.port()],
        None,
        |cfg| {
            // Port 1 is closed: the judge backend is unreachable.
            cfg.judge.kind = JudgeKind::Ollama;
            cfg.judge.url = "http://127.0.0.1:1".into();
            cfg.judge.request_timeout_secs = 1;
        },
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let serve = tokio::spawn(proxy.clone().serve(listener, judge_rx));

    // GET /unknown is on an allowed host but outside the documented contract:
    // the fast layer is ambiguous, so the slow layer must rule on it.
    let req = format!(
        "GET http://127.0.0.1:{}/unknown HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        backend_addr.port(),
        backend_addr.port()
    );
    let (status, _resp) = proxy_request(proxy_addr, &req).await;
    assert!(
        status.contains("403"),
        "a request that could not be judged must be refused, got: {status}"
    );

    // The slow layer must also have escalated: the session is killed.
    let fired = tokio::time::timeout(std::time::Duration::from_secs(10), kill.wait()).await;
    assert!(
        fired.is_ok(),
        "an unavailable judge must terminate the session (fail closed)"
    );

    // The proxy stops accepting new connections once the kill switch has
    // fired (the session is gone): the point is that nothing was forwarded
    // and that the termination happened at all.

    let forwarded = tokio::time::timeout(std::time::Duration::from_millis(200), backend_rx).await;
    match forwarded {
        Err(_) => {}
        Ok(Ok(n)) => assert_eq!(n, 0, "nothing must reach the backend"),
        Ok(Err(_)) => {}
    }

    serve.abort();
}
