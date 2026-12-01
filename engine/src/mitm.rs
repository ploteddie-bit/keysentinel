//! Deep TLS inspection (the `mitm` feature): terminate and re-inspect HTTPS.
//!
//! In the default `tunnel` mode an HTTPS CONNECT is host-allow-listed and then
//! spliced opaquely: only metadata (destination, volume) is visible. To detect
//! exfiltration *inside* an otherwise allowed channel the boundary must read the
//! request contents, which means terminating TLS with a certificate the cell
//! trusts and opening a fresh, validated TLS connection to the real upstream.
//! This is the deliberate depth-versus-intrusiveness tradeoff the article
//! describes in section 5.6.
//!
//! What this module does, end to end:
//!   1. Load or generate a local CA, persisted under the incidents directory.
//!      The CA private key is written with `0600` and never logged.
//!   2. Mint a short-lived leaf certificate for the requested host, signed by
//!      that CA, cached per host for the process lifetime.
//!   3. Terminate TLS toward the cell, offering only `http/1.1` over ALPN.
//!   4. Open a validating TLS client connection to the real upstream (Mozilla
//!      roots via webpki-roots, `http/1.1` ALPN).
//!   5. Run an HTTP/1.1 hold-inspect-release loop over the two decrypted
//!      streams, reusing the framing primitives in `proxy.rs`, applying the
//!      same fast policy, and mirroring triggered transactions to the slow
//!      layer. Records are tagged `Protocol::HttpsMitm`.
//!
//! Honest boundary: this proves the *path of use* and the *visible behavior* of
//! the API are in contract. It cannot prove what the remote vendor does with
//! the data on its own servers.

use crate::config::Enforcement;
use crate::incident::{Action, IncidentReport};
use crate::model::{FastVerdict, Protocol, Transaction};
use crate::policy;
use crate::proxy::{
    self, build_request_head, build_response_head, header_value, read_body, read_head,
    request_framing, response_framing, Framed, MAX_BODY_BYTES, MAX_HEAD_BYTES,
    UPSTREAM_READ_TIMEOUT,
};
use crate::util::now_unix_ms;
use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// The single CA + the per-host leaf cache, built once per process. We key the
/// leaf cache by host so repeated CONNECTs to the same vendor reuse one cert.
struct MitmState {
    ca_cert: Certificate,
    ca_key: KeyPair,
    leaves: Mutex<HashMap<String, Arc<ServerConfig>>>,
    /// Validated client config for talking to real upstreams (built once).
    client: Arc<ClientConfig>,
}

static STATE: OnceLock<Arc<MitmState>> = OnceLock::new();

/// Entry point called by the proxy for a CONNECT in `mitm` mode. On any setup
/// failure it falls back to an opaque tunnel and says so, so a MITM problem
/// never takes the protected workload offline (fail-open on inspection, the
/// allow-list having already been enforced by the caller).
pub async fn handle(
    proxy: Arc<proxy::Proxy>,
    client: TcpStream,
    host: String,
    port: u16,
    tx: Transaction,
    host_allowed: bool,
) -> Result<()> {
    let state = match state(&proxy) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, host = %host, "MITM setup failed; falling back to opaque tunnel");
            return tunnel_fallback(&proxy, client, &host, port, tx, host_allowed).await;
        }
    };

    let server_config = match state.leaf_for_host(&host) {
        Ok(cfg) => cfg,
        Err(e) => {
            tracing::warn!(error = %e, host = %host, "leaf minting failed; falling back to opaque tunnel");
            return tunnel_fallback(&proxy, client, &host, port, tx, host_allowed).await;
        }
    };

    inspect(proxy, client, host, port, server_config, state.client.clone()).await
}

/// Build (once) the process-wide MITM state: load or generate the CA, build the
/// validated client config.
fn state(proxy: &proxy::Proxy) -> Result<Arc<MitmState>> {
    if let Some(s) = STATE.get() {
        return Ok(s.clone());
    }
    // Persist the CA under `<incidents_dir>/../ca` so it lives beside the run
    // but outside the per-incident files. Fall back to the incidents dir.
    let dir = ca_dir(&proxy.cfg.incidents_dir);
    ensure_ca_dir(&dir)?;

    let (ca_cert, ca_key) = load_or_generate_ca(&dir)?;
    let client = build_client_config()?;

    let built = Arc::new(MitmState {
        ca_cert,
        ca_key,
        leaves: Mutex::new(HashMap::new()),
        client: Arc::new(client),
    });
    // If another task won the race, use theirs; ours is dropped harmlessly.
    let _ = STATE.set(built.clone());
    Ok(STATE.get().cloned().unwrap_or(built))
}

/// Create the CA directory with owner-only permissions: it holds the CA
/// private key, which must never be readable by another user.
fn ensure_ca_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating CA dir {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("hardening CA dir {}", dir.display()))?;
    }
    Ok(())
}

fn ca_dir(incidents_dir: &Path) -> PathBuf {
    incidents_dir
        .parent()
        .map(|p| p.join("ca"))
        .unwrap_or_else(|| incidents_dir.join("ca"))
}

/// Load the CA from `<dir>/ca-cert.pem` + `<dir>/ca-key.pem` if both exist and
/// parse; otherwise generate a fresh CA and persist it (key with `0600`).
fn load_or_generate_ca(dir: &Path) -> Result<(Certificate, KeyPair)> {
    let cert_path = dir.join("ca-cert.pem");
    let key_path = dir.join("ca-key.pem");

    if cert_path.exists() && key_path.exists() {
        match reload_ca(&cert_path, &key_path) {
            Ok(pair) => {
                tracing::info!(dir = %dir.display(), "loaded existing MITM CA");
                return Ok(pair);
            }
            Err(e) => {
                tracing::warn!(error = %e, "existing MITM CA failed to load; regenerating");
            }
        }
    }

    let (cert, key) = generate_ca()?;
    std::fs::write(&cert_path, cert.pem())
        .with_context(|| format!("writing {}", cert_path.display()))?;
    write_secret(&key_path, &key.serialize_pem())
        .with_context(|| format!("writing {}", key_path.display()))?;
    tracing::warn!(
        cert = %cert_path.display(),
        "generated a new MITM CA; the cell must trust this certificate for deep inspection to work"
    );
    Ok((cert, key))
}

fn reload_ca(cert_path: &Path, key_path: &Path) -> Result<(Certificate, KeyPair)> {
    let key_pem = std::fs::read_to_string(key_path)?;
    let ca_key = KeyPair::from_pem(&key_pem).context("parsing persisted CA key")?;
    let cert_pem = std::fs::read_to_string(cert_path)?;
    let params = CertificateParams::from_ca_cert_pem(&cert_pem).context("parsing persisted CA cert")?;
    // Re-issue an issuer certificate from the persisted params and key. The
    // cell trusts the persisted cert; leaves signed by this key chain to it
    // because the issuer DN and signing key are identical.
    let ca_cert = params.self_signed(&ca_key).context("rebuilding CA certificate")?;
    Ok((ca_cert, ca_key))
}

fn generate_ca() -> Result<(Certificate, KeyPair)> {
    let mut params = CertificateParams::new(Vec::new()).context("CA params")?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::OrganizationName, "KeySentinel");
    params
        .distinguished_name
        .push(DnType::CommonName, "KeySentinel local MITM CA");
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    params.key_usages.push(KeyUsagePurpose::CrlSign);

    let key = KeyPair::generate().context("generating CA key")?;
    let cert = params.self_signed(&key).context("self-signing CA")?;
    Ok((cert, key))
}

/// A Mozilla-roots client config, ALPN `http/1.1`, full certificate validation.
fn build_client_config() -> Result<ClientConfig> {
    install_crypto_provider();
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

impl MitmState {
    /// A `ServerConfig` presenting a leaf for `host`, minted on first use and
    /// cached. ALPN offers only `http/1.1`, so the inspected stream is HTTP/1.1.
    fn leaf_for_host(&self, host: &str) -> Result<Arc<ServerConfig>> {
        let key = host.to_ascii_lowercase();
        if let Some(cfg) = self.leaves.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
            return Ok(cfg.clone());
        }

        let (leaf_cert, leaf_key) = self.mint_leaf(host)?;
        let chain: Vec<CertificateDer<'static>> =
            vec![leaf_cert.der().clone(), self.ca_cert.der().clone()];
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        install_crypto_provider();
        let mut cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(chain, key_der)
            .context("building leaf server config")?;
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let cfg = Arc::new(cfg);

        self.leaves
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, cfg.clone());
        Ok(cfg)
    }

    fn mint_leaf(&self, host: &str) -> Result<(Certificate, KeyPair)> {
        let mut params =
            CertificateParams::new(vec![host.to_string()]).context("leaf params")?;
        params.distinguished_name.push(DnType::CommonName, host);
        params.use_authority_key_identifier_extension = true;
        params.key_usages.push(KeyUsagePurpose::DigitalSignature);
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);

        let leaf_key = KeyPair::generate().context("generating leaf key")?;
        let leaf_cert = params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .context("signing leaf with CA")?;
        Ok((leaf_cert, leaf_key))
    }
}

/// The deep-inspection path: TLS-terminate toward the cell, TLS-connect to the
/// upstream, and run an HTTP/1.1 inspect loop between the two decrypted sides.
async fn inspect(
    proxy: Arc<proxy::Proxy>,
    mut client: TcpStream,
    host: String,
    port: u16,
    server_config: Arc<ServerConfig>,
    client_config: Arc<ClientConfig>,
) -> Result<()> {
    // Acknowledge the CONNECT so the cell starts its TLS handshake with us.
    client
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await?;
    client.flush().await?;

    // Terminate TLS toward the cell using the host's leaf.
    let acceptor = TlsAcceptor::from(server_config);
    let mut cell_tls = acceptor
        .accept(client)
        .await
        .context("TLS handshake with cell failed")?;

    // Open and validate a TLS connection to the real upstream.
    let upstream_tcp =
        tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host.as_str(), port)))
            .await
            .context("upstream connect timed out")?
            .context("upstream connect failed")?;
    let connector = TlsConnector::from(client_config);
    let server_name = ServerName::try_from(host.clone())
        .context("invalid upstream server name")?
        .to_owned();
    let mut up_tls = connector
        .connect(server_name, upstream_tcp)
        .await
        .context("TLS handshake with upstream failed")?;

    // Finding G note: MITM is ONE EXCHANGE PER CONNECTION. The shared
    // `build_request_head` forces `Connection: close` toward the upstream, so
    // the validated upstream TLS socket is single-use: it is closed by the
    // server after the first response. We therefore do not loop reusing
    // `up_tls`. We inspect exactly one decrypted request/response pair and then
    // tear both sides down. A client that wants a second request opens a new
    // CONNECT, which mints/reuses the cached leaf and a fresh upstream socket.
    // (Full upstream keep-alive would require either not forcing close on the
    // MITM path or reconnecting per exchange; that is a deliberate follow-up,
    // not done here, to keep the head-builder behavior uniform with plain HTTP.)
    tokio::select! {
        _ = proxy.kill.wait() => {}
        res = inspect_one(&proxy, &mut cell_tls, &mut up_tls, &host, port) => {
            if let Err(e) = res {
                tracing::debug!(host = %host, error = %e, "mitm exchange ended");
            }
        }
    }
    let _ = cell_tls.shutdown().await;
    let _ = up_tls.shutdown().await;
    Ok(())
}

/// Inspect exactly one decrypted request/response pair. Returns `Ok(true)` if
/// the connection may carry another exchange, `Ok(false)` on a clean close.
async fn inspect_one<C, U>(
    proxy: &Arc<proxy::Proxy>,
    cell: &mut C,
    upstream: &mut U,
    host: &str,
    port: u16,
) -> Result<bool>
where
    C: AsyncReadExt + AsyncWriteExt + Unpin,
    U: AsyncReadExt + AsyncWriteExt + Unpin,
{
    // --- request from the cell ---
    let (head, leftover) = match read_head(cell, MAX_HEAD_BYTES).await? {
        Some(parts) => parts,
        None => return Ok(false), // cell closed the TLS stream cleanly
    };

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    if req.parse(&head).context("parsing decrypted request head")?.is_partial() {
        anyhow::bail!("incomplete decrypted request head");
    }
    let method = req.method.unwrap_or("").to_string();
    let path = req.path.unwrap_or("/").to_string();
    let authorization_present = header_value(req.headers, "authorization").is_some();
    let req_framing = request_framing(req.headers);
    let req_len = crate::proxy::content_length(req.headers).unwrap_or(0);

    let seq = proxy.state.next_seq();
    let mut tx = Transaction {
        session_id: proxy.state.session_id,
        seq,
        protocol: Protocol::HttpsMitm,
        method: method.clone(),
        host: host.to_string(),
        port,
        path: path.clone(),
        authorization_present,
        request_len: req_len,
        response_status: None,
        response_len: 0,
        started_unix_ms: now_unix_ms(),
    };

    if proxy.kill.is_killed() {
        write_simple(cell, "403 Forbidden", b"keysentinel: session terminated\n").await?;
        return Ok(false);
    }

    // Fast layer on the decrypted request (same rules as plain HTTP).
    let verdict = policy::evaluate_request(&tx, &proxy.specs, &proxy.cfg);
    let host_allowed = proxy.specs.host_allowed(host);
    let endpoint_in_contract = matches!(verdict, FastVerdict::Allow);

    if let FastVerdict::Deny { reason } = &verdict {
        if proxy.cfg.enforcement == Enforcement::Block {
            write_simple(cell, "403 Forbidden", b"keysentinel: request blocked\n").await?;
            let id = proxy.incidents.next_id();
            let report = IncidentReport::new_redacted(id, &tx, Action::Blocked, reason.clone(), None, &proxy.redactor);
            if let Err(e) = proxy.incidents.write(&report) {
                tracing::error!(error = %e, "blocked decrypted request incident report could not be written");
            }
            tracing::warn!(
                host = %host,
                path = %proxy.redactor.redact(crate::incident::strip_query(&path)),
                reason = %proxy.redactor.redact(reason),
                "blocked decrypted request (mitm)"
            );
            // High-severity fast-deny: reliably enqueue so the judge sees it.
            let rec = proxy.build_record(&tx, host_allowed, endpoint_in_contract, &format!("mitm fast-deny: {reason}"));
            proxy.mirror_reliable(rec).await;
            return Ok(false);
        }
        tracing::warn!(host = %host, reason = %reason, "would block decrypted request (observe mode); forwarding");
    }

    // A client that sent `Expect: 100-continue` waits for the interim reply
    // before sending its body: we must produce it ourselves, or the client and
    // the proxy deadlock until the client timeout.
    if header_value(req.headers, "expect")
        .map(|v| v.eq_ignore_ascii_case("100-continue"))
        .unwrap_or(false)
    {
        cell.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
        cell.flush().await?;
    }

    // Hold the request body, then forward upstream over the validated TLS.
    let body = {
        let mut framed = Framed::new(leftover, cell);
        read_body(&mut framed, req_framing, MAX_BODY_BYTES)
            .await
            .context("reading decrypted request body")?
    };

    // The measured size is the bytes actually read: a chunked body carries no
    // Content-Length, so the documented bound must be applied here too.
    tx.request_len = body.len();
    if let Some(limit) = policy::request_bound(&method, host, &path, &proxy.specs) {
        if body.len() > limit {
            let reason = format!(
                "request body {} bytes exceeds documented bound {} for {}",
                body.len(),
                limit,
                host
            );
            write_simple(
                cell,
                "403 Forbidden",
                b"keysentinel: request body exceeds documented bound\n",
            )
            .await?;
            let id = proxy.incidents.next_id();
            let report = IncidentReport::new_redacted(
                id,
                &tx,
                Action::Blocked,
                reason.clone(),
                None,
                &proxy.redactor,
            );
            if let Err(e) = proxy.incidents.write(&report) {
                tracing::error!(error = %e, "oversized request incident report could not be written");
            }
            tracing::warn!(host = %host, reason = %reason, "blocked decrypted request over documented bound");
            return Ok(false);
        }
    }

    let out_head = build_request_head(&method, &path, host, port, req.headers, body.len());
    upstream.write_all(&out_head).await?;
    upstream.write_all(&body).await?;
    upstream.flush().await?;

    // --- response from upstream ---
    let (resp_head, resp_leftover) = tokio::time::timeout(
        UPSTREAM_READ_TIMEOUT,
        read_head(upstream, MAX_HEAD_BYTES),
    )
    .await
    .map_err(|_| anyhow::anyhow!("upstream response head timed out after {:?}", UPSTREAM_READ_TIMEOUT))?
    .context("reading the decrypted upstream response head")?
    .ok_or_else(|| anyhow::anyhow!("upstream closed before responding"))?;
    let mut rheaders = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut rheaders);
    if resp.parse(&resp_head).context("parsing decrypted response head")?.is_partial() {
        anyhow::bail!("incomplete decrypted response head");
    }
    let status = resp.code.unwrap_or(0);
    let reason = resp.reason.unwrap_or("").to_string();
    let resp_framing = response_framing(resp.headers, status, &method);
    let keep_alive = response_keep_alive(req.headers, resp.headers);

    let resp_body = {
        let mut framed = Framed::new(resp_leftover, upstream);
        tokio::time::timeout(
            UPSTREAM_READ_TIMEOUT,
            read_body(&mut framed, resp_framing, MAX_BODY_BYTES),
        )
        .await
        .map_err(|_| anyhow::anyhow!("upstream response body timed out after {:?}", UPSTREAM_READ_TIMEOUT))?
        .context("reading decrypted response body")?
    };

    // Relay the response back into the cell's TLS stream.
    let client_head = build_response_head(status, &reason, resp.headers, resp_body.len());
    cell.write_all(&client_head).await?;
    cell.write_all(&resp_body).await?;
    cell.flush().await?;

    // Update session aggregates and decide whether the slow layer sees this.
    tx.response_status = Some(status);
    tx.response_len = resp_body.len();
    proxy.state.add_request_bytes(tx.request_len as u64);
    let (is_new_host, _distinct) = proxy.state.observe_host(host);
    if host_allowed && !endpoint_in_contract {
        proxy.state.note_off_contract();
    }

    let response_over = policy::response_over_bound(&tx, &proxy.specs);
    let sample_hit = proxy.background_sample_hit();
    let trigger = if let FastVerdict::Deny { reason } = &verdict {
        Some(format!("mitm fast-deny: {reason}"))
    } else if let Some(r) = response_over {
        Some(format!("mitm oversized response: {r}"))
    } else if let FastVerdict::Ambiguous { reason } = &verdict {
        Some(format!("mitm ambiguous: {reason}"))
    } else if is_new_host {
        Some("mitm new destination host".to_string())
    } else if sample_hit {
        Some("mitm background sample".to_string())
    } else {
        None
    };
    if let Some(t) = trigger {
        let rec = proxy.build_record(&tx, host_allowed, endpoint_in_contract, &t);
        if proxy::is_high_severity_trigger(&t) {
            proxy.mirror_reliable(rec).await;
        } else {
            proxy.mirror(rec);
        }
    }

    Ok(keep_alive)
}

/// HTTP/1.1 keep-alive unless either side asked to close.
fn response_keep_alive(req_headers: &[httparse::Header<'_>], resp_headers: &[httparse::Header<'_>]) -> bool {
    let closed = |hs: &[httparse::Header<'_>]| {
        header_value(hs, "connection")
            .map(|v| v.to_ascii_lowercase().contains("close"))
            .unwrap_or(false)
    };
    !closed(req_headers) && !closed(resp_headers)
}

async fn write_simple<W: AsyncWriteExt + Unpin>(w: &mut W, status_line: &str, body: &[u8]) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    w.write_all(head.as_bytes()).await?;
    w.write_all(body).await?;
    w.flush().await
}

/// Opaque tunnel used when MITM setup or leaf minting fails. The allow-list has
/// already been enforced by the caller; this preserves availability.
async fn tunnel_fallback(
    proxy: &Arc<proxy::Proxy>,
    mut client: TcpStream,
    host: &str,
    port: u16,
    tx: Transaction,
    host_allowed: bool,
) -> Result<()> {
    let mut upstream = match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port))).await {
        Ok(Ok(s)) => s,
        _ => {
            write_simple(&mut client, "502 Bad Gateway", b"keysentinel: upstream error\n").await?;
            return Ok(());
        }
    };
    client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?;
    client.flush().await?;

    let (c2u, u2c) = tokio::select! {
        r = tokio::io::copy_bidirectional(&mut client, &mut upstream) => r.unwrap_or((0, 0)),
        _ = proxy.kill.wait() => {
            let _ = client.shutdown().await;
            let _ = upstream.shutdown().await;
            (0, 0)
        }
    };

    let mut done = tx;
    done.request_len = c2u as usize;
    done.response_len = u2c as usize;
    proxy.state.add_request_bytes(done.request_len as u64);
    let (is_new_host, _d) = proxy.state.observe_host(host);
    if is_new_host || proxy.background_sample_hit() {
        let rec = proxy.build_record(&done, host_allowed, false, "mitm fallback tunnel (metadata only)");
        proxy.mirror(rec);
    }
    Ok(())
}

/// rustls needs a process-default crypto provider before any config is built.
/// tokio-rustls pulls in `aws_lc_rs`; install it once, ignoring the error that
/// means "already installed".
fn install_crypto_provider() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ca_generates_and_signs_a_leaf() {
        // The whole certificate chain must build without a network or disk.
        let (ca_cert, ca_key) = generate_ca().unwrap();
        let state = MitmState {
            ca_cert,
            ca_key,
            leaves: Mutex::new(HashMap::new()),
            client: Arc::new(build_client_config().unwrap()),
        };
        let (leaf, _key) = state.mint_leaf("api.openai.com").unwrap();
        // A leaf cert serializes to a non-empty DER blob.
        assert!(!leaf.der().is_empty());
    }

    #[test]
    fn leaf_config_is_cached_per_host() {
        let (ca_cert, ca_key) = generate_ca().unwrap();
        let state = MitmState {
            ca_cert,
            ca_key,
            leaves: Mutex::new(HashMap::new()),
            client: Arc::new(build_client_config().unwrap()),
        };
        let a = state.leaf_for_host("api.openai.com").unwrap();
        let b = state.leaf_for_host("API.OpenAI.com").unwrap(); // case-insensitive
        assert!(Arc::ptr_eq(&a, &b), "same host must reuse one leaf config");
        let c = state.leaf_for_host("httpbin.org").unwrap();
        assert!(!Arc::ptr_eq(&a, &c), "different hosts get different leaves");
    }

    #[test]
    fn ca_round_trips_through_pem() {
        let dir = std::env::temp_dir().join(format!("ks-mitm-ca-{}", now_unix_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert, key) = generate_ca().unwrap();
        std::fs::write(dir.join("ca-cert.pem"), cert.pem()).unwrap();
        std::fs::write(dir.join("ca-key.pem"), key.serialize_pem()).unwrap();

        // Reloading must yield a usable issuer that can still sign leaves.
        let (rcert, rkey) = reload_ca(&dir.join("ca-cert.pem"), &dir.join("ca-key.pem")).unwrap();
        let state = MitmState {
            ca_cert: rcert,
            ca_key: rkey,
            leaves: Mutex::new(HashMap::new()),
            client: Arc::new(build_client_config().unwrap()),
        };
        assert!(state.leaf_for_host("api.openai.com").is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The CA directory holds the CA private key: it must be owner-only.
    #[cfg(unix)]
    #[test]
    fn ca_dir_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ks-ca-dir-{}", now_unix_ms()));
        ensure_ca_dir(&dir).unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "the CA dir must be owner-only, got {mode:o}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Write a secret file with owner-only permissions where the platform supports
/// it. The CA private key must never be world-readable, and never logged.
#[cfg(unix)]
fn write_secret(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(contents.as_bytes())
}

#[cfg(not(unix))]
fn write_secret(path: &Path, contents: &str) -> std::io::Result<()> {
    std::fs::write(path, contents)
}
