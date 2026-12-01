//! Hermetic integration edge cases for the plain-HTTP proxy path.
//!
//! Same style as `proxy_http.rs`: in-process `127.0.0.1:0` backends with the
//! OS-assigned port read back, no TLS, no LLM, no sleeps used as
//! synchronization. These exercise behaviors that only show up end-to-end:
//!   * a chunked request body is decoded and forwarded with a correct
//!     Content-Length (the proxy normalizes framing),
//!   * an origin-form request with no Host header is rejected 400 and never
//!     forwarded,
//!   * a non-default upstream port is honored, not defaulted to 80,
//!   * a client that connects and closes before sending a request is handled
//!     gracefully (no panic, no hang).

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

/// A backend that accepts one connection, reads the full request (head plus a
/// Content-Length body if present), replies 200, and reports the *entire* raw
/// request bytes it received so the test can assert how the proxy reframed it.
async fn spawn_capturing_backend(
    body: &'static str,
) -> (std::net::SocketAddr, oneshot::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();

    tokio::spawn(async move {
        let (mut sock, _) = match listener.accept().await {
            Ok(p) => p,
            Err(_) => {
                let _ = tx.send(Vec::new());
                return;
            }
        };
        // Read until we have the head, then read exactly Content-Length more.
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let head_end = loop {
            match sock.read(&mut tmp).await {
                Ok(0) => break None,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(p) = find(&buf, b"\r\n\r\n") {
                        break Some(p + 4);
                    }
                }
                Err(_) => break None,
            }
        };
        if let Some(he) = head_end {
            let head = String::from_utf8_lossy(&buf[..he]).to_ascii_lowercase();
            let want = head
                .split("content-length:")
                .nth(1)
                .and_then(|s| s.split("\r\n").next())
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(0);
            while buf.len() < he + want {
                match sock.read(&mut tmp).await {
                    Ok(0) => break,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    Err(_) => break,
                }
            }
        }
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = sock.write_all(response.as_bytes()).await;
        let _ = sock.flush().await;
        let _ = tx.send(buf);
    });

    (addr, rx)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Allow-list holds exactly `127.0.0.1` with an in-contract `POST /upload` and
/// `GET /ok`. Incidents under a unique temp dir. `allowed_ports` documents the
/// (OS-assigned) backend port so the port allow-list (finding D) permits it; an
/// empty slice leaves the default `[80, 443]`.
fn build_proxy(
    allowed_ports: &[u16],
) -> (
    Arc<Proxy>,
    Arc<KillSwitch>,
    tokio::sync::mpsc::Receiver<keysentinel::model::TransactionRecord>,
    PathBuf,
) {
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
        endpoints: vec![
            Endpoint {
                method: "POST".into(),
                path: "/upload".into(),
                max_request_bytes: None,
                max_response_bytes: None,
            },
            Endpoint {
                method: "GET".into(),
                path: "/ok".into(),
                max_request_bytes: None,
                max_response_bytes: None,
            },
        ],
    }]));

    let incidents_dir = std::env::temp_dir().join(format!(
        "ks-edge-{}-{}",
        std::process::id(),
        keysentinel::util::now_unix_ms()
    ));
    let incidents = Arc::new(IncidentWriter::new(&incidents_dir).unwrap());

    let cfg = Config {
        listen: "127.0.0.1:0".into(),
        incidents_dir: incidents_dir.clone(),
        ..Default::default()
    };
    let redactor = Arc::new(Redactor::default());
    let kill = Arc::new(KillSwitch::new());

    let (proxy, judge_rx) = Proxy::new(cfg, specs, redactor, kill.clone(), incidents);
    (proxy, kill, judge_rx, incidents_dir)
}

async fn send_raw(proxy_addr: std::net::SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut conn = TcpStream::connect(proxy_addr).await.unwrap();
    conn.write_all(request).await.unwrap();
    conn.flush().await.unwrap();
    let mut resp = Vec::new();
    conn.read_to_end(&mut resp).await.unwrap();
    resp
}

fn status_line(resp: &[u8]) -> String {
    String::from_utf8_lossy(resp).lines().next().unwrap_or("").to_string()
}

/// A chunked request body is decoded by the proxy and forwarded to the upstream
/// with a single, correct Content-Length (no Transfer-Encoding leaks through).
#[tokio::test]
async fn chunked_request_body_is_decoded_and_forwarded_with_length() {
    let (backend_addr, backend_rx) = spawn_capturing_backend("ok").await;
    let (proxy, _kill, judge_rx, dir) = build_proxy(&[backend_addr.port()]);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let serve = tokio::spawn(proxy.clone().serve(listener, judge_rx));

    // "Wiki" + "pedia" chunked = 9 bytes of payload.
    let req = format!(
        "POST http://127.0.0.1:{port}/upload HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Transfer-Encoding: chunked\r\n\
         Connection: close\r\n\r\n\
         4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n",
        port = backend_addr.port()
    );
    let resp = send_raw(proxy_addr, req.as_bytes()).await;
    assert!(status_line(&resp).contains("200"), "expected 200, got: {}", status_line(&resp));

    let received = backend_rx.await.unwrap();
    let received = String::from_utf8_lossy(&received);
    // The upstream must see a decoded body and a Content-Length, NOT chunked.
    assert!(received.contains("Wikipedia"), "decoded chunked body must reach upstream; got:\n{received}");
    assert!(
        received.to_ascii_lowercase().contains("content-length: 9"),
        "proxy must reframe chunked -> Content-Length: 9; got:\n{received}"
    );
    assert!(
        !received.to_ascii_lowercase().contains("transfer-encoding"),
        "Transfer-Encoding must not be forwarded after decoding; got:\n{received}"
    );

    serve.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Origin-form request with no Host header is unroutable: the proxy returns 400
/// and never opens an upstream connection.
#[tokio::test]
async fn origin_form_without_host_header_is_400_and_not_forwarded() {
    // This backend must never be contacted; we don't even know a target for it.
    let (proxy, _kill, judge_rx, dir) = build_proxy(&[]);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let serve = tokio::spawn(proxy.clone().serve(listener, judge_rx));

    // Origin-form target, deliberately no Host header.
    let req = b"GET /v1/models HTTP/1.1\r\nConnection: close\r\n\r\n";
    let resp = send_raw(proxy_addr, req).await;
    assert!(
        status_line(&resp).contains("400"),
        "origin-form without Host must be 400, got: {}",
        status_line(&resp)
    );

    serve.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

/// A non-default upstream port is honored (the backend binds an arbitrary OS
/// port; the proxy must connect to exactly that port, not 80).
#[tokio::test]
async fn unusual_upstream_port_is_honored() {
    let (backend_addr, backend_rx) = spawn_capturing_backend("port-ok").await;
    let (proxy, _kill, judge_rx, dir) = build_proxy(&[backend_addr.port()]);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let serve = tokio::spawn(proxy.clone().serve(listener, judge_rx));

    let port = backend_addr.port(); // OS-assigned, never 80
    let req = format!(
        "GET http://127.0.0.1:{port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    let resp = send_raw(proxy_addr, req.as_bytes()).await;
    assert!(status_line(&resp).contains("200"), "expected 200 from port {port}, got: {}", status_line(&resp));
    assert!(String::from_utf8_lossy(&resp).contains("port-ok"));

    // Backend on the unusual port actually received the request.
    let received = backend_rx.await.unwrap();
    assert!(!received.is_empty(), "the unusual-port backend must have been reached");
    // And the forwarded Host carried the right port.
    let received = String::from_utf8_lossy(&received).to_ascii_lowercase();
    assert!(
        received.contains(&format!("host: 127.0.0.1:{port}")),
        "forwarded Host must carry the unusual port; got:\n{received}"
    );

    serve.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

/// A client that connects and closes immediately, without sending a request, is
/// handled gracefully: the connection task ends with no panic and the proxy
/// keeps serving subsequent clients.
#[tokio::test]
async fn client_closes_before_request_is_handled_gracefully() {
    let (backend_addr, _backend_rx) = spawn_capturing_backend("ok").await;
    let (proxy, _kill, judge_rx, dir) = build_proxy(&[backend_addr.port()]);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let serve = tokio::spawn(proxy.clone().serve(listener, judge_rx));

    // 1) Connect and immediately close, sending nothing.
    {
        let conn = TcpStream::connect(proxy_addr).await.unwrap();
        drop(conn);
    }

    // 2) The proxy must still serve a normal request afterwards.
    let req = format!(
        "GET http://127.0.0.1:{port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n",
        port = backend_addr.port()
    );
    let resp = send_raw(proxy_addr, req.as_bytes()).await;
    assert!(
        status_line(&resp).contains("200"),
        "proxy must keep serving after a no-request client; got: {}",
        status_line(&resp)
    );

    serve.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
