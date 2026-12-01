//! The inline inspection proxy: the bump in the wire.
//!
//! A KeySentinel process protects exactly one cell. The code under test is
//! pointed at this proxy (via `HTTP(S)_PROXY`). For plain HTTP the proxy holds
//! the full request, judges it against the knowledge base, and releases or
//! drops it (hold-inspect-release). For HTTPS it enforces the host allow-list on
//! the CONNECT target and tunnels the bytes (metadata inspection); deep content
//! inspection requires the `mitm` feature and a trusted local CA.
//!
//! The fast layer runs in the hot path on 100% of traffic. A mirror of each
//! triggered transaction is handed to the slow layer (the judge) off the hot
//! path; an escalating verdict fires the kill switch, after which the fast layer
//! denies everything.

use crate::config::{Config, Enforcement, Mode};
use crate::incident::{strip_query, Action, IncidentReport, IncidentWriter};
use crate::judge::Judge;
use crate::killswitch::KillSwitch;
use crate::model::{Decision, FastVerdict, Protocol, Transaction, TransactionRecord};
use crate::policy;
use crate::redact::Redactor;
use crate::session::SessionState;
use crate::spec::SpecStore;
use crate::util::now_unix_ms;
use anyhow::{Context, Result};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};

/// Maximum size of a request/response head we will buffer (defense against an
/// abusive client filling memory before the body even starts).
pub(crate) const MAX_HEAD_BYTES: usize = 64 * 1024;

/// Maximum body we hold for inspection. A message larger than this is itself a
/// signal; we refuse to forward it rather than stream it past the inspector.
pub(crate) const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Upstream connect timeout.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Deadline for reading the upstream response head and body. Without it an
/// upstream that accepts the connection and then goes silent pins the
/// connection task and its semaphore permit forever, and enough of them stop
/// the proxy from accepting anything (finding F, upstream side).
pub(crate) const UPSTREAM_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Per-request deadline for reading a request head and body from the client
/// (finding F: slow-loris defense). A client that dribbles bytes or stalls
/// mid-message past this is dropped rather than pinning a task forever.
const CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum number of client connections handled concurrently (finding F:
/// bound the per-connection task fan-out). Excess connections wait for a permit
/// rather than spawning unbounded tasks.
const MAX_CONCURRENT_CONNECTIONS: usize = 512;

pub struct Proxy {
    pub cfg: Config,
    pub specs: Arc<SpecStore>,
    pub redactor: Arc<Redactor>,
    pub kill: Arc<KillSwitch>,
    pub incidents: Arc<IncidentWriter>,
    pub state: Arc<SessionState>,
    judge: Arc<Judge>,
    judge_tx: mpsc::Sender<TransactionRecord>,
    sample_counter: AtomicU64,
    /// Count of low-severity mirrors dropped because the slow-layer queue was
    /// full. Surfaced at WARN, never silently swallowed (finding C). A
    /// high-severity fast-deny never uses the lossy path, so it is never here.
    dropped_mirrors: AtomicU64,
    /// Bounds the number of in-flight connection handlers (finding F).
    conn_limit: Arc<Semaphore>,
}

impl Proxy {
    /// Build the proxy. Returns the shared handle plus the judge receiver that
    /// [`Proxy::serve`] consumes on the slow layer.
    pub fn new(
        cfg: Config,
        specs: Arc<SpecStore>,
        redactor: Arc<Redactor>,
        kill: Arc<KillSwitch>,
        incidents: Arc<IncidentWriter>,
    ) -> (Arc<Proxy>, mpsc::Receiver<TransactionRecord>) {
        let (judge_tx, judge_rx) = mpsc::channel(1024);
        let judge = Arc::new(
            Judge::from_config(&cfg.judge)
                .with_redactor(&redactor)
                .with_unavailable_policy(cfg.judge.on_unavailable),
        );
        let session_id = now_unix_ms() as u64;
        let proxy = Arc::new(Proxy {
            cfg,
            specs,
            redactor,
            kill,
            incidents,
            state: Arc::new(SessionState::new(session_id)),
            judge,
            judge_tx,
            sample_counter: AtomicU64::new(0),
            dropped_mirrors: AtomicU64::new(0),
            conn_limit: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS)),
        });
        (proxy, judge_rx)
    }

    pub fn judge_label(&self) -> &'static str {
        self.judge.label()
    }

    /// Run the proxy: spawn the slow layer and the recurring re-check, then
    /// accept connections until the kill switch fires or the listener errors.
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        judge_rx: mpsc::Receiver<TransactionRecord>,
    ) -> Result<()> {
        // Slow layer: one consumer for the mirrored stream.
        {
            let judge = self.judge.clone();
            let specs = self.specs.clone();
            let kill = self.kill.clone();
            let incidents = self.incidents.clone();
            let redactor = self.redactor.clone();
            let escalate_on = self.cfg.judge.escalate_on;
            tokio::spawn(async move {
                judge_worker(judge_rx, judge, specs, kill, incidents, redactor, escalate_on).await;
            });
        }
        // Recurring re-check (rug-pull defense).
        {
            let specs = self.specs.clone();
            let kill = self.kill.clone();
            let interval = self.cfg.sampling.recheck_interval_secs;
            let specs_dir = self.cfg.specs_dir.clone();
            let on_drift = self.cfg.sampling.on_drift;
            tokio::spawn(async move {
                crate::recheck::run(interval, specs, specs_dir, kill, on_drift).await;
            });
        }

        tracing::info!(
            listen = %self.cfg.listen,
            mode = ?self.cfg.mode,
            judge = self.judge.label(),
            vendors = self.specs.vendor_count(),
            "KeySentinel proxy ready"
        );

        loop {
            tokio::select! {
                _ = self.kill.wait() => {
                    tracing::warn!("kill switch fired; proxy stops accepting new connections");
                    break;
                }
                accepted = listener.accept() => {
                    let (sock, peer) = accepted.context("accept failed")?;
                    // Bound concurrent connections (finding F). Acquire a permit
                    // before spawning; the permit is held for the connection's
                    // lifetime and released when the handler task ends. Under
                    // saturation new connections wait here rather than fanning
                    // out unbounded tasks.
                    let permit = match self.conn_limit.clone().acquire_owned().await {
                        Ok(p) => p,
                        Err(_) => break, // semaphore closed: shutting down
                    };
                    let me = self.clone();
                    tokio::spawn(async move {
                        let _permit = permit; // released on task end
                        if let Err(e) = me.handle_conn(sock, peer).await {
                            tracing::debug!(error = %e, "connection handler ended with error");
                        }
                    });
                }
            }
        }
        Ok(())
    }

    async fn handle_conn(self: Arc<Self>, mut client: TcpStream, _peer: SocketAddr) -> Result<()> {
        // Slow-loris defense (finding F): bound how long we wait for the head.
        let head_read = tokio::time::timeout(CLIENT_READ_TIMEOUT, read_head(&mut client, MAX_HEAD_BYTES))
            .await
            .map_err(|_| anyhow::anyhow!("client request head timed out after {:?}", CLIENT_READ_TIMEOUT))?;
        let (head, leftover) = match head_read? {
            Some(parts) => parts,
            None => return Ok(()), // clean close before any request
        };

        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut req = httparse::Request::new(&mut headers);
        let parsed = req.parse(&head).context("parsing client request head")?;
        if parsed.is_partial() {
            anyhow::bail!("incomplete request head");
        }
        let method = req.method.unwrap_or("").to_string();
        let target = req.path.unwrap_or("").to_string();

        if method.eq_ignore_ascii_case("CONNECT") {
            self.handle_connect(client, &target, req.headers, leftover).await
        } else {
            self.handle_http(client, &method, &target, req.headers, leftover).await
        }
    }

    // ---- HTTP (plain) ----------------------------------------------------

    async fn handle_http(
        self: Arc<Self>,
        mut client: TcpStream,
        method: &str,
        target: &str,
        req_headers: &[httparse::Header<'_>],
        leftover: Vec<u8>,
    ) -> Result<()> {
        let host_hdr = header_value(req_headers, "host");
        let (host, port, path) = match resolve_http_target(target, host_hdr) {
            Some(t) => t,
            None => {
                write_simple_response(&mut client, "400 Bad Request", b"keysentinel: unsupported request target\n").await?;
                return Ok(());
            }
        };

        let req_len = content_length(req_headers).unwrap_or(0);
        let authorization_present = header_value(req_headers, "authorization").is_some();
        let seq = self.state.next_seq();

        let mut tx = Transaction {
            session_id: self.state.session_id,
            seq,
            protocol: Protocol::Http,
            method: method.to_string(),
            host: host.clone(),
            port,
            path: path.clone(),
            authorization_present,
            request_len: req_len,
            response_status: None,
            response_len: 0,
            started_unix_ms: now_unix_ms(),
        };

        // Kill switch: once a session is judged hostile, deny everything.
        if self.kill.is_killed() {
            write_simple_response(&mut client, "403 Forbidden", b"keysentinel: session terminated\n").await?;
            return Ok(());
        }

        let verdict = policy::evaluate_request(&tx, &self.specs, &self.cfg);
        let host_allowed = self.specs.host_allowed(&host);
        let endpoint_in_contract = matches!(verdict, FastVerdict::Allow);

        // Selective deep inspection: hold an ambiguous request for a synchronous
        // opinion from the slow layer before release.
        let mut deep_verdict = None;
        let effective = match &verdict {
            FastVerdict::Ambiguous { .. }
                if self.cfg.selective_deep_inspection && !matches!(self.judge.label(), "none") =>
            {
                let rec = self.build_record(&tx, host_allowed, endpoint_in_contract, "selective deep inspection");
                let timeout = Duration::from_millis(self.cfg.judge_timeout_ms);
                match tokio::time::timeout(timeout, self.judge.evaluate(&rec, &self.specs)).await {
                    Ok(v) => {
                        let escalate = v.decision.rank() >= self.cfg.judge.escalate_on.rank()
                            && v.decision != Decision::Clean;
                        deep_verdict = Some(v);
                        if escalate {
                            FastVerdict::Deny { reason: "slow layer judged this request malicious".into() }
                        } else {
                            FastVerdict::Allow
                        }
                    }
                    Err(_) => {
                        // Fail closed: a request that could not be judged is
                        // not a request that passed.
                        FastVerdict::Deny {
                            reason: "slow layer unavailable (timeout); failing closed".into(),
                        }
                    }
                }
            }
            other => other.clone(),
        };

        let blocking = self.cfg.enforcement == Enforcement::Block;
        if let FastVerdict::Deny { reason } = &effective {
            if blocking {
                write_simple_response(&mut client, "403 Forbidden", b"keysentinel: request blocked\n").await?;
                let id = self.incidents.next_id();
                let report = IncidentReport::new_redacted(id, &tx, Action::Blocked, reason.clone(), deep_verdict.clone(), &self.redactor);
                if let Err(e) = self.incidents.write(&report) {
                    tracing::error!(error = %e, "blocked request incident report could not be written");
                }
                tracing::warn!(host = %host, path = %self.redactor.redact(strip_query(&path)), reason = %self.redactor.redact(reason), "blocked request");
                // High-severity fast-deny: reliably enqueue so the slow layer
                // always sees it and can escalate the whole session to a kill.
                let rec = self.build_record(&tx, host_allowed, endpoint_in_contract, &format!("fast-deny: {reason}"));
                self.mirror_reliable(rec).await;
                return Ok(());
            }
            // observe mode: fall through and forward, but record the would-block.
            tracing::warn!(host = %host, reason = %self.redactor.redact(reason), "would block (observe mode); forwarding");
        }

        // Forward to upstream.
        match self
            .forward_http(&mut client, &mut tx, req_headers, leftover)
            .await
        {
            Ok((status, resp_len)) => {
                tx.response_status = Some(status);
                tx.response_len = resp_len;
            }
            Err(e) => {
                tracing::debug!(host = %host, error = %e, "upstream forward failed");
                let _ = write_simple_response(&mut client, "502 Bad Gateway", b"keysentinel: upstream error\n").await;
                return Ok(());
            }
        }

        // Update session aggregates.
        self.state.add_request_bytes(tx.request_len as u64);
        let (is_new_host, distinct) = self.state.observe_host(&host);
        if host_allowed && !endpoint_in_contract {
            self.state.note_off_contract();
        }
        let _ = distinct;

        // Decide whether the slow layer should see this transaction.
        let response_over = policy::response_over_bound(&tx, &self.specs);
        let sample_hit = self.background_sample_hit();
        if let Some(trigger) = self.decide_trigger(&effective, &verdict, is_new_host, response_over.as_deref(), sample_hit) {
            let rec = self.build_record(&tx, host_allowed, endpoint_in_contract, &trigger);
            // High-severity triggers (fast-deny in observe mode, oversized
            // response) must reach the judge reliably; low-severity samples may
            // be dropped under flood but are counted (finding C).
            if is_high_severity_trigger(&trigger) {
                self.mirror_reliable(rec).await;
            } else {
                self.mirror(rec);
            }
        }
        Ok(())
    }

    async fn forward_http(
        &self,
        client: &mut TcpStream,
        tx: &mut Transaction,
        req_headers: &[httparse::Header<'_>],
        leftover: Vec<u8>,
    ) -> Result<(u16, usize)> {
        // A client that sent `Expect: 100-continue` waits for the interim reply
        // before sending its body. We hold-inspect-release, so we must produce
        // it ourselves or the client and the proxy deadlock until the client
        // timeout.
        if header_value(req_headers, "expect")
            .map(|v| v.eq_ignore_ascii_case("100-continue"))
            .unwrap_or(false)
        {
            client.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
            client.flush().await?;
        }

        // Read the full request body (hold-inspect-release). Bounded by an idle
        // read deadline so a client that stalls mid-body cannot pin this task
        // (finding F).
        let framing = request_framing(req_headers);
        let body = {
            let mut framed = Framed::new(leftover, client);
            tokio::time::timeout(CLIENT_READ_TIMEOUT, read_body(&mut framed, framing, MAX_BODY_BYTES))
                .await
                .map_err(|_| anyhow::anyhow!("client request body timed out after {:?}", CLIENT_READ_TIMEOUT))?
                .context("reading request body")?
        };

        // The measured size is the number of bytes actually read, whatever the
        // framing: a chunked body carries no Content-Length, and the
        // documented bound must apply to it too.
        tx.request_len = body.len();

        // Payload bound, applied to the bytes really read. The fast layer could
        // only compare the declared Content-Length, which a chunked request
        // leaves at zero.
        if let Some(limit) = policy::request_bound(&tx.method, &tx.host, &tx.path, &self.specs) {
            if body.len() > limit {
                let reason = format!(
                    "request body {} bytes exceeds documented bound {} for {}",
                    body.len(),
                    limit,
                    tx.host
                );
                write_simple_response(
                    client,
                    "403 Forbidden",
                    b"keysentinel: request body exceeds documented bound\n",
                )
                .await?;
                let id = self.incidents.next_id();
                let report = IncidentReport::new_redacted(
                    id,
                    tx,
                    Action::Blocked,
                    reason.clone(),
                    None,
                    &self.redactor,
                );
                if let Err(e) = self.incidents.write(&report) {
                    tracing::error!(error = %e, "oversized request incident report could not be written");
                }
                tracing::warn!(host = %tx.host, reason = %reason, "blocked request over documented bound");
                return Ok((403, 0));
            }
        }

        // Connect upstream.
        let mut upstream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((tx.host.as_str(), tx.port)))
            .await
            .context("upstream connect timed out")?
            .context("upstream connect failed")?;

        // Rebuild the request in origin form with a clean header set.
        let head = build_request_head(&tx.method, &tx.path, &tx.host, tx.port, req_headers, body.len());
        upstream.write_all(&head).await?;
        upstream.write_all(&body).await?;
        upstream.flush().await?;

        // Read the response head. Bounded: an upstream that accepts and then
        // goes silent must not pin this task and its semaphore permit.
        let (resp_head, resp_leftover) = tokio::time::timeout(
            UPSTREAM_READ_TIMEOUT,
            read_head(&mut upstream, MAX_HEAD_BYTES),
        )
        .await
        .map_err(|_| {
            anyhow::anyhow!("upstream response head timed out after {:?}", UPSTREAM_READ_TIMEOUT)
        })?
        .context("reading the upstream response head")?
        .ok_or_else(|| anyhow::anyhow!("upstream closed before sending a response"))?;

        let mut rheaders = [httparse::EMPTY_HEADER; 64];
        let mut resp = httparse::Response::new(&mut rheaders);
        if resp.parse(&resp_head).context("parsing upstream response head")?.is_partial() {
            anyhow::bail!("incomplete response head");
        }
        let status = resp.code.unwrap_or(0);
        let reason = resp.reason.unwrap_or("").to_string();

        let resp_framing = response_framing(resp.headers, status, &tx.method);
        let resp_body = {
            let mut framed = Framed::new(resp_leftover, &mut upstream);
            tokio::time::timeout(
                UPSTREAM_READ_TIMEOUT,
                read_body(&mut framed, resp_framing, MAX_BODY_BYTES),
            )
            .await
            .map_err(|_| {
                anyhow::anyhow!("upstream response body timed out after {:?}", UPSTREAM_READ_TIMEOUT)
            })?
            .context("reading response body")?
        };

        // Forward the response to the client with a normalized framing.
        let out_head = build_response_head(status, &reason, resp.headers, resp_body.len());
        client.write_all(&out_head).await?;
        client.write_all(&resp_body).await?;
        client.flush().await?;
        Ok((status, resp_body.len()))
    }

    // ---- HTTPS (CONNECT) -------------------------------------------------

    async fn handle_connect(
        self: Arc<Self>,
        mut client: TcpStream,
        target: &str,
        _req_headers: &[httparse::Header<'_>],
        leftover: Vec<u8>,
    ) -> Result<()> {
        let (host, port) = match parse_authority(target) {
            Some(t) => t,
            None => {
                write_simple_response(&mut client, "400 Bad Request", b"keysentinel: bad CONNECT target\n").await?;
                return Ok(());
            }
        };

        let seq = self.state.next_seq();
        let tx = Transaction {
            session_id: self.state.session_id,
            seq,
            protocol: Protocol::HttpsTunnel,
            method: "CONNECT".to_string(),
            host: host.clone(),
            port,
            path: String::new(),
            authorization_present: false,
            request_len: 0,
            response_status: None,
            response_len: 0,
            started_unix_ms: now_unix_ms(),
        };

        let host_allowed = self.specs.host_allowed(&host);
        // Fail closed on an undocumented port too (finding D): an allowed host
        // on a port the vendor does not document must not tunnel through.
        let port_allowed = self.specs.host_port_allowed(&host, port);
        let destination_allowed = host_allowed && port_allowed;
        if self.kill.is_killed() || (!destination_allowed && self.cfg.enforcement == Enforcement::Block) {
            write_simple_response(&mut client, "403 Forbidden", b"keysentinel: destination blocked\n").await?;
            if !destination_allowed {
                let id = self.incidents.next_id();
                let reason = if !host_allowed {
                    format!("CONNECT to {host} is not in any vendor allow-list")
                } else {
                    format!("CONNECT to {host}:{port} uses a port not documented for that vendor")
                };
                let report = IncidentReport::new_redacted(id, &tx, Action::Blocked, reason.clone(), None, &self.redactor);
                if let Err(e) = self.incidents.write(&report) {
                    tracing::error!(error = %e, "blocked CONNECT incident report could not be written");
                }
                tracing::warn!(host = %host, port = port, "blocked CONNECT to undocumented destination");
                // High-severity fast-deny: reliably enqueue so the judge always
                // sees the exfiltration attempt and can escalate to a kill.
                let rec = self.build_record(&tx, host_allowed, false, &format!("fast-deny: {reason}"));
                self.mirror_reliable(rec).await;
            }
            return Ok(());
        }

        #[cfg(feature = "mitm")]
        if self.cfg.mode == Mode::Mitm {
            return self.handle_connect_mitm(client, host, port, tx, host_allowed).await;
        }
        #[cfg(not(feature = "mitm"))]
        if self.cfg.mode == Mode::Mitm {
            tracing::warn!("mode = mitm but binary built without the `mitm` feature; tunneling instead");
        }

        // Tunnel mode: connect upstream first so we can still report a failure.
        let mut upstream = match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host.as_str(), port))).await {
            Ok(Ok(s)) => s,
            _ => {
                write_simple_response(&mut client, "502 Bad Gateway", b"keysentinel: upstream error\n").await?;
                return Ok(());
            }
        };
        client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?;
        client.flush().await?;
        if !leftover.is_empty() {
            upstream.write_all(&leftover).await?;
        }

        // Splice, abortable by the kill switch.
        let (c2u, u2c) = tokio::select! {
            r = tokio::io::copy_bidirectional(&mut client, &mut upstream) => r.unwrap_or((0, 0)),
            _ = self.kill.wait() => {
                let _ = client.shutdown().await;
                let _ = upstream.shutdown().await;
                (0, 0)
            }
        };

        let mut done = tx;
        done.request_len = c2u as usize + leftover.len();
        done.response_len = u2c as usize;
        self.state.add_request_bytes(done.request_len as u64);
        let (is_new_host, _distinct) = self.state.observe_host(&host);
        let trigger = if is_new_host {
            "new HTTPS destination (metadata only)"
        } else {
            "https tunnel"
        };
        // Tunnels are metadata-only; sample them so the slow layer keeps a view.
        if is_new_host || self.background_sample_hit() {
            let rec = self.build_record(&done, host_allowed, false, trigger);
            self.mirror(rec);
        }
        Ok(())
    }

    #[cfg(feature = "mitm")]
    async fn handle_connect_mitm(
        self: Arc<Self>,
        client: TcpStream,
        host: String,
        port: u16,
        tx: Transaction,
        host_allowed: bool,
    ) -> Result<()> {
        crate::mitm::handle(self, client, host, port, tx, host_allowed).await
    }

    // ---- slow-layer plumbing --------------------------------------------

    pub(crate) fn build_record(
        &self,
        tx: &Transaction,
        host_allowed: bool,
        endpoint_in_contract: bool,
        trigger: &str,
    ) -> TransactionRecord {
        TransactionRecord {
            tx: tx.clone(),
            trigger: trigger.to_string(),
            host_allowed,
            endpoint_in_contract,
            distinct_hosts: 0, // filled below from session state
            session_request_bytes: self.state.request_bytes(),
            off_contract_count: self.state.off_contract(),
        }
    }

    /// Mirror a *low-severity* sample (new-host / background / ambiguous) to the
    /// slow layer without blocking the hot path. If the queue is full the sample
    /// is dropped, but never silently: the drop is counted and logged at WARN so
    /// an outrun judge is visible. High-severity events must use
    /// [`Proxy::mirror_reliable`] instead, never this path.
    pub(crate) fn mirror(&self, mut rec: TransactionRecord) {
        // Snapshot distinct hosts at send time without mutating the set.
        let (_seen, distinct) = self.state.observe_host(&rec.tx.host);
        rec.distinct_hosts = distinct;
        if let Err(e) = self.judge_tx.try_send(rec) {
            let dropped = self.dropped_mirrors.fetch_add(1, Ordering::Relaxed) + 1;
            tracing::warn!(
                error = %e,
                dropped_total = dropped,
                "slow-layer queue full; dropped a low-severity mirror sample (judge may be outrun)"
            );
        }
    }

    /// Reliably enqueue a *high-severity* mirror (a fast-deny: undocumented
    /// host, undocumented port, oversized response). The request has already
    /// been refused in the hot path, so a little back-pressure on the mirror is
    /// acceptable; what is not acceptable is losing the very event that would
    /// escalate the whole session to a kill. This awaits queue space rather than
    /// dropping. Kill semantics are unchanged: the kill remains a judge decision
    /// taken in `judge_worker`, this only guarantees the judge *sees* the event.
    pub(crate) async fn mirror_reliable(&self, mut rec: TransactionRecord) {
        let (_seen, distinct) = self.state.observe_host(&rec.tx.host);
        rec.distinct_hosts = distinct;
        if let Err(e) = self.judge_tx.send(rec).await {
            // Only fails if the receiver is gone (slow layer stopped); there is
            // nothing left to escalate to, so log it rather than dropping it
            // silently.
            tracing::warn!(error = %e, "slow-layer receiver closed; could not enqueue a high-severity mirror");
        }
    }

    pub(crate) fn background_sample_hit(&self) -> bool {
        let every = self.cfg.sampling.background_every;
        if every == 0 {
            return false;
        }
        let n = self.sample_counter.fetch_add(1, Ordering::Relaxed) + 1;
        n.is_multiple_of(every)
    }

    fn decide_trigger(
        &self,
        effective: &FastVerdict,
        original: &FastVerdict,
        is_new_host: bool,
        response_over: Option<&str>,
        sample_hit: bool,
    ) -> Option<String> {
        if let FastVerdict::Deny { reason } = effective {
            return Some(format!("fast-deny: {reason}"));
        }
        if let Some(r) = response_over {
            return Some(format!("oversized response: {r}"));
        }
        if let FastVerdict::Ambiguous { reason } = original {
            return Some(format!("ambiguous: {reason}"));
        }
        if is_new_host {
            return Some("new destination host".to_string());
        }
        if sample_hit {
            return Some("background sample".to_string());
        }
        None
    }
}

/// Whether a mirror trigger names an event that must never be silently lost
/// (finding C). These are the events that can escalate the session to a kill:
/// a fast-deny (undocumented host or port) and an oversized response. New-host
/// and background samples are low-severity coverage and may be dropped under
/// flood (counted, not silent).
pub(crate) fn is_high_severity_trigger(trigger: &str) -> bool {
    trigger.starts_with("fast-deny:")
        || trigger.starts_with("mitm fast-deny:")
        || trigger.starts_with("oversized response:")
        || trigger.starts_with("mitm oversized response:")
}

async fn judge_worker(
    mut rx: mpsc::Receiver<TransactionRecord>,
    judge: Arc<Judge>,
    specs: Arc<SpecStore>,
    kill: Arc<KillSwitch>,
    incidents: Arc<IncidentWriter>,
    redactor: Arc<Redactor>,
    escalate_on: Decision,
) {
    while let Some(rec) = rx.recv().await {
        // The evaluation runs in its own task, so a panic inside the judge is
        // observable here instead of silently disarming the slow layer.
        let verdict = {
            let judge_task = judge.clone();
            let specs_task = specs.clone();
            let rec_task = rec.clone();
            match tokio::spawn(async move { judge_task.evaluate(&rec_task, &specs_task).await }).await {
                Ok(v) => v,
                Err(e) => {
                    tracing::error!(error = %e, "slow layer panicked; failing closed");
                    crate::model::JudgeVerdict {
                        decision: Decision::Malicious,
                        confidence: 0.0,
                        rationale: format!("slow layer panicked, failing closed: {e}"),
                        triggered_by: rec.trigger.clone(),
                    }
                }
            }
        };
        let escalate = verdict.decision.rank() >= escalate_on.rank() && verdict.decision != Decision::Clean;
        if escalate {
            let fired = kill.fire();
            let id = incidents.next_id();
            let report = IncidentReport::new_redacted(id, &rec.tx, Action::Killed, rec.trigger.clone(), Some(verdict.clone()), &redactor);
            // The kill is logged whatever happens to the report: a failed
            // write must never hide the fact that the session was terminated.
            match incidents.write(&report) {
                Ok(path) => tracing::error!(
                    host = %rec.tx.host,
                    decision = ?verdict.decision,
                    report = %path.display(),
                    fired,
                    "KILL: slow layer escalated; session terminated"
                ),
                Err(e) => tracing::error!(
                    host = %rec.tx.host,
                    decision = ?verdict.decision,
                    error = %e,
                    fired,
                    "KILL: session terminated but the incident report could NOT be written"
                ),
            }
        } else if verdict.decision != Decision::Clean {
            let id = incidents.next_id();
            let report = IncidentReport::new_redacted(id, &rec.tx, Action::Flagged, rec.trigger.clone(), Some(verdict.clone()), &redactor);
            if let Err(e) = incidents.write(&report) {
                tracing::error!(error = %e, "flagged incident report could not be written");
            }
            tracing::warn!(host = %rec.tx.host, decision = ?verdict.decision, "flagged (below escalation floor)");
        }
    }
}

// ====================== HTTP framing primitives ==========================

/// A reader that yields buffered bytes (the leftover after the head) before
/// pulling more from the stream. Lets us frame bodies precisely.
pub(crate) struct Framed<'a, R: AsyncReadExt + Unpin> {
    buf: Vec<u8>,
    src: &'a mut R,
    eof: bool,
}

impl<'a, R: AsyncReadExt + Unpin> Framed<'a, R> {
    pub(crate) fn new(prebuf: Vec<u8>, src: &'a mut R) -> Self {
        Self { buf: prebuf, src, eof: false }
    }

    async fn fill(&mut self) -> std::io::Result<usize> {
        if self.eof {
            return Ok(0);
        }
        // Bound buffer growth (finding E): never let the internal buffer exceed
        // the body cap plus one slack window. This protects the chunk-size line
        // and EOF paths from a peer that streams without a delimiter, on top of
        // the per-chunk bound in `read_body`.
        if self.buf.len() > MAX_BODY_BYTES.saturating_add(MAX_HEAD_BYTES) {
            return Err(too_large());
        }
        let mut tmp = [0u8; 16 * 1024];
        let n = self.src.read(&mut tmp).await?;
        if n == 0 {
            self.eof = true;
        } else {
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Ok(n)
    }

    async fn read_exact_vec(&mut self, n: usize) -> std::io::Result<Vec<u8>> {
        while self.buf.len() < n {
            if self.fill().await? == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "stream ended before body was complete",
                ));
            }
        }
        let rest = self.buf.split_off(n);
        Ok(std::mem::replace(&mut self.buf, rest))
    }

    async fn read_line(&mut self) -> std::io::Result<Vec<u8>> {
        loop {
            if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let rest = self.buf.split_off(pos + 1);
                return Ok(std::mem::replace(&mut self.buf, rest));
            }
            if self.fill().await? == 0 {
                if self.buf.is_empty() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "stream ended mid-line",
                    ));
                }
                return Ok(std::mem::take(&mut self.buf));
            }
        }
    }

    async fn read_to_eof(&mut self, cap: usize) -> std::io::Result<Vec<u8>> {
        while !self.eof {
            if self.buf.len() > cap {
                return Err(too_large());
            }
            if self.fill().await? == 0 {
                break;
            }
        }
        if self.buf.len() > cap {
            return Err(too_large());
        }
        Ok(std::mem::take(&mut self.buf))
    }
}

fn too_large() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, "message exceeds inspection buffer")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Framing {
    Length(usize),
    Chunked,
    Eof,
    None,
}

pub(crate) async fn read_body<R: AsyncReadExt + Unpin>(
    framed: &mut Framed<'_, R>,
    framing: Framing,
    cap: usize,
) -> std::io::Result<Vec<u8>> {
    match framing {
        Framing::None => Ok(Vec::new()),
        Framing::Length(n) => {
            if n > cap {
                return Err(too_large());
            }
            framed.read_exact_vec(n).await
        }
        Framing::Eof => framed.read_to_eof(cap).await,
        Framing::Chunked => {
            let mut out = Vec::new();
            loop {
                let line = framed.read_line().await?;
                let s = std::str::from_utf8(&line).unwrap_or("").trim();
                let size_part = s.split(';').next().unwrap_or("").trim();
                let size = usize::from_str_radix(size_part, 16)
                    .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad chunk size"))?;
                if size == 0 {
                    // Consume trailers up to the terminating blank line.
                    loop {
                        let t = framed.read_line().await?;
                        if t == b"\r\n" || t == b"\n" || t.is_empty() {
                            break;
                        }
                    }
                    break;
                }
                // Bound BEFORE buffering the chunk (finding E). A single declared
                // chunk larger than the cap, or one that would push the running
                // total over the cap, is refused up front so we never read a
                // multi-megabyte chunk into memory just to reject it afterwards.
                if size > cap || out.len() + size > cap {
                    return Err(too_large());
                }
                let data = framed.read_exact_vec(size).await?;
                out.extend_from_slice(&data);
                let _crlf = framed.read_exact_vec(2).await?; // trailing CRLF
            }
            Ok(out)
        }
    }
}

pub(crate) fn request_framing(headers: &[httparse::Header<'_>]) -> Framing {
    if is_chunked(headers) {
        Framing::Chunked
    } else if let Some(n) = content_length(headers) {
        Framing::Length(n)
    } else {
        Framing::None
    }
}

pub(crate) fn response_framing(headers: &[httparse::Header<'_>], status: u16, req_method: &str) -> Framing {
    if req_method.eq_ignore_ascii_case("HEAD")
        || status == 204
        || status == 304
        || (100..200).contains(&status)
    {
        return Framing::None;
    }
    if is_chunked(headers) {
        Framing::Chunked
    } else if let Some(n) = content_length(headers) {
        Framing::Length(n)
    } else {
        Framing::Eof
    }
}

// ====================== header / target helpers ==========================

pub(crate) fn header_value<'a>(headers: &'a [httparse::Header<'a>], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .and_then(|h| std::str::from_utf8(h.value).ok())
}

pub(crate) fn content_length(headers: &[httparse::Header<'_>]) -> Option<usize> {
    header_value(headers, "content-length").and_then(|v| v.trim().parse().ok())
}

fn is_chunked(headers: &[httparse::Header<'_>]) -> bool {
    header_value(headers, "transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false)
}

/// Hop-by-hop and proxy-specific headers we must not forward upstream.
fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "proxy-connection"
            | "proxy-authorization"
            | "keep-alive"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            | "expect"
            | "host"
    )
}

/// Parse `host:port` from a CONNECT target. A CONNECT always carries a port.
/// Handles IPv6 literals in bracketed form (`[::1]:443`); the brackets are
/// stripped so the host matches the resolver and the allow-list (finding G).
fn parse_authority(target: &str) -> Option<(String, u16)> {
    if let Some(rest) = target.strip_prefix('[') {
        // Bracketed IPv6: `[host]:port`.
        let (host, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':')?;
        let port: u16 = port.parse().ok()?;
        if host.is_empty() {
            return None;
        }
        return Some((host.to_string(), port));
    }
    let (host, port) = target.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port))
}

/// Resolve an HTTP request target (absolute-form from a proxy, or origin-form
/// plus a Host header) into `(host, port, path-with-query)`.
fn resolve_http_target(target: &str, host_header: Option<&str>) -> Option<(String, u16, String)> {
    if let Some(rest) = target.strip_prefix("http://") {
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (host, port) = split_host_port(authority, 80)?;
        return Some((host, port, path.to_string()));
    }
    if target.starts_with("https://") {
        return None; // plain proxying of an https absolute URL is not supported
    }
    if target.starts_with('/') {
        let authority = host_header?;
        let (host, port) = split_host_port(authority, 80)?;
        return Some((host, port, target.to_string()));
    }
    None
}

/// Split an authority into `(host, port)`. Handles IPv6 literals in bracketed
/// form: `[::1]` (default port) and `[::1]:8443`. The brackets are stripped so
/// the bare address is what reaches the resolver and the allow-list comparison
/// (finding G); without this, `rsplit_once(':')` would mangle every IPv6 host.
fn split_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    if authority.is_empty() {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        // Bracketed IPv6, with or without a trailing `:port`.
        let (host, after) = rest.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        let port = match after {
            "" => default_port,
            p => p.strip_prefix(':')?.parse().ok()?,
        };
        return Some((host.to_string(), port));
    }
    match authority.rsplit_once(':') {
        // A bare (unbracketed) IPv6 literal has multiple colons; treat the whole
        // thing as the host on the default port rather than splitting on the
        // last colon (which would steal a hextet as a "port").
        Some(_) if authority.matches(':').count() > 1 => Some((authority.to_string(), default_port)),
        Some((h, p)) => {
            let port = p.parse().ok()?;
            Some((h.to_string(), port))
        }
        None => Some((authority.to_string(), default_port)),
    }
}

pub(crate) fn build_request_head(
    method: &str,
    path: &str,
    host: &str,
    port: u16,
    headers: &[httparse::Header<'_>],
    body_len: usize,
) -> Vec<u8> {
    let mut out = format!("{method} {path} HTTP/1.1\r\n");
    // Re-bracket a bare IPv6 literal so the Host header is valid (finding G):
    // the host arrives unbracketed from the resolver, but `[::1]:443` is the
    // only valid authority form for an IPv6 address with a port.
    let is_ipv6 = host.contains(':');
    let host_for_header = if is_ipv6 { format!("[{host}]") } else { host.to_string() };
    let host_line = if port == 80 {
        host_for_header
    } else {
        format!("{host_for_header}:{port}")
    };
    out.push_str(&format!("Host: {host_line}\r\n"));
    for h in headers {
        if h.name.is_empty() || is_hop_by_hop(h.name) {
            continue;
        }
        if let Ok(v) = std::str::from_utf8(h.value) {
            out.push_str(&format!("{}: {}\r\n", h.name, v));
        }
    }
    out.push_str(&format!("Content-Length: {body_len}\r\n"));
    out.push_str("Connection: close\r\n\r\n");
    out.into_bytes()
}

pub(crate) fn build_response_head(status: u16, reason: &str, headers: &[httparse::Header<'_>], body_len: usize) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status} {reason}\r\n");
    for h in headers {
        if h.name.is_empty() {
            continue;
        }
        let lname = h.name.to_ascii_lowercase();
        if matches!(lname.as_str(), "connection" | "transfer-encoding" | "content-length" | "keep-alive") {
            continue;
        }
        if let Ok(v) = std::str::from_utf8(h.value) {
            out.push_str(&format!("{}: {}\r\n", h.name, v));
        }
    }
    out.push_str(&format!("Content-Length: {body_len}\r\n"));
    out.push_str("Connection: close\r\n\r\n");
    out.into_bytes()
}

pub(crate) async fn read_head<R: AsyncReadExt + Unpin>(
    r: &mut R,
    max: usize,
) -> std::io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut tmp = [0u8; 8 * 1024];
    loop {
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            let head = buf[..pos + 4].to_vec();
            let leftover = buf[pos + 4..].to_vec();
            return Ok(Some((head, leftover)));
        }
        if buf.len() > max {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "request head too large"));
        }
        let n = r.read(&mut tmp).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "connection closed mid-head"));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

async fn write_simple_response<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    status_line: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    w.write_all(head.as_bytes()).await?;
    w.write_all(body).await?;
    w.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_absolute_http_target() {
        let (h, p, path) = resolve_http_target("http://api.demo.com:8080/v1/x?q=1", None).unwrap();
        assert_eq!(h, "api.demo.com");
        assert_eq!(p, 8080);
        assert_eq!(path, "/v1/x?q=1");
    }

    #[test]
    fn absolute_target_default_port_and_root() {
        let (h, p, path) = resolve_http_target("http://example.com", None).unwrap();
        assert_eq!((h.as_str(), p, path.as_str()), ("example.com", 80, "/"));
    }

    #[test]
    fn origin_form_uses_host_header() {
        let r = resolve_http_target("/v1/models", Some("api.demo.com")).unwrap();
        assert_eq!(r, ("api.demo.com".to_string(), 80, "/v1/models".to_string()));
    }

    #[test]
    fn https_absolute_unsupported() {
        assert!(resolve_http_target("https://x.com/a", None).is_none());
        assert!(resolve_http_target("/a", None).is_none());
    }

    #[test]
    fn connect_authority() {
        assert_eq!(parse_authority("api.demo.com:443"), Some(("api.demo.com".to_string(), 443)));
        assert_eq!(parse_authority("noport"), None);
    }

    // Finding G: IPv6 authorities (bracketed) must be parsed with the brackets
    // stripped, so the bare address is what reaches the resolver and the
    // allow-list. Both CONNECT (parse_authority) and HTTP (split_host_port) and
    // the absolute-form resolver must agree.
    #[test]
    fn ipv6_bracketed_authority_strips_brackets() {
        // CONNECT form, always has a port.
        assert_eq!(parse_authority("[::1]:443"), Some(("::1".to_string(), 443)));
        assert_eq!(
            parse_authority("[2001:db8::1]:8443"),
            Some(("2001:db8::1".to_string(), 8443))
        );
        // split_host_port: bracketed with and without an explicit port.
        assert_eq!(split_host_port("[::1]:8443", 80), Some(("::1".to_string(), 8443)));
        assert_eq!(split_host_port("[::1]", 443), Some(("::1".to_string(), 443)));
        // A bare (unbracketed) IPv6 literal must not be split on its last colon.
        assert_eq!(split_host_port("2001:db8::1", 443), Some(("2001:db8::1".to_string(), 443)));
        // Absolute-form HTTP target with a bracketed IPv6 authority.
        let (h, p, path) = resolve_http_target("http://[::1]:8080/v1/x", None).unwrap();
        assert_eq!((h.as_str(), p, path.as_str()), ("::1", 8080, "/v1/x"));
    }

    // The Host header re-brackets a bare IPv6 host so the forwarded authority is
    // valid (finding G).
    #[test]
    fn request_head_brackets_ipv6_host() {
        let head = build_request_head("GET", "/x", "::1", 8443, &[], 0);
        let s = String::from_utf8(head).unwrap();
        assert!(s.contains("Host: [::1]:8443\r\n"), "IPv6 Host must be bracketed; got:\n{s}");
    }

    #[test]
    fn hop_by_hop_filtered_authorization_kept() {
        assert!(is_hop_by_hop("Proxy-Connection"));
        assert!(is_hop_by_hop("Host"));
        assert!(!is_hop_by_hop("Authorization"));
        assert!(!is_hop_by_hop("User-Agent"));
    }

    #[test]
    fn request_head_sets_host_and_length_and_keeps_auth() {
        let headers = [
            httparse::Header { name: "Authorization", value: b"Bearer secret" },
            httparse::Header { name: "Proxy-Connection", value: b"keep-alive" },
            httparse::Header { name: "User-Agent", value: b"demo" },
        ];
        let head = build_request_head("POST", "/v1/chat", "api.demo.com", 443, &headers, 12);
        let s = String::from_utf8(head).unwrap();
        assert!(s.starts_with("POST /v1/chat HTTP/1.1\r\n"));
        assert!(s.contains("Host: api.demo.com:443\r\n"));
        assert!(s.contains("Authorization: Bearer secret\r\n"));
        assert!(!s.contains("Proxy-Connection"));
        assert!(s.contains("Content-Length: 12\r\n"));
        assert!(s.contains("Connection: close\r\n"));
    }

    #[tokio::test]
    async fn read_head_splits_head_and_leftover() {
        use std::io::Cursor;
        let mut c = Cursor::new(b"GET / HTTP/1.1\r\nHost: x\r\n\r\nBODYBYTES".to_vec());
        let (head, leftover) = read_head(&mut c, 4096).await.unwrap().unwrap();
        assert!(head.ends_with(b"\r\n\r\n"));
        assert_eq!(leftover, b"BODYBYTES");
    }

    #[tokio::test]
    async fn chunked_body_is_decoded() {
        use std::io::Cursor;
        // "Wiki" + "pedia" then zero chunk.
        let raw = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n".to_vec();
        let mut src = Cursor::new(raw);
        let mut framed = Framed::new(Vec::new(), &mut src);
        let body = read_body(&mut framed, Framing::Chunked, 1024).await.unwrap();
        assert_eq!(body, b"Wikipedia");
    }

    #[tokio::test]
    async fn length_body_respects_cap() {
        use std::io::Cursor;
        let mut src = Cursor::new(b"hello".to_vec());
        let mut framed = Framed::new(Vec::new(), &mut src);
        let err = read_body(&mut framed, Framing::Length(5), 4).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    // A declared Content-Length above MAX_BODY_BYTES is refused *before* a byte
    // is read: the proxy will not stream a message larger than the inspection
    // buffer past the inspector. We assert against the real constant, not a
    // local stand-in, so a change to the cap is exercised here.
    #[tokio::test]
    async fn body_over_max_body_bytes_is_refused() {
        use std::io::Cursor;
        // Source is empty; the cap must reject on the declared length alone,
        // never reaching a read. Declared length = cap + 1.
        let mut src = Cursor::new(Vec::<u8>::new());
        let mut framed = Framed::new(Vec::new(), &mut src);
        let err = read_body(&mut framed, Framing::Length(MAX_BODY_BYTES + 1), MAX_BODY_BYTES)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    // A chunked body whose accumulated size crosses the cap is refused even
    // though no single chunk declared an oversized length up front.
    #[tokio::test]
    async fn chunked_body_over_cap_is_refused() {
        use std::io::Cursor;
        // Two 8-byte chunks = 16 bytes of payload, cap is 10.
        let raw = b"8\r\nAAAAAAAA\r\n8\r\nBBBBBBBB\r\n0\r\n\r\n".to_vec();
        let mut src = Cursor::new(raw);
        let mut framed = Framed::new(Vec::new(), &mut src);
        let err = read_body(&mut framed, Framing::Chunked, 10).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    // Finding E (memory DoS): a single declared chunk larger than the cap is
    // refused on its declared size ALONE, before any of its bytes are read. The
    // source carries the oversized size line but NO chunk data; the old code
    // would have called read_exact_vec(size) and tried to buffer it, the new
    // code rejects up front. We prove the rejection happens without consuming a
    // body the source never provides.
    #[tokio::test]
    async fn oversized_single_chunk_is_refused_before_buffering() {
        use std::io::Cursor;
        // Declares a 1 MiB chunk (0x100000) with a cap of 16 bytes; no data.
        let raw = b"100000\r\n".to_vec();
        let mut src = Cursor::new(raw);
        let mut framed = Framed::new(Vec::new(), &mut src);
        let err = read_body(&mut framed, Framing::Chunked, 16).await.unwrap_err();
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::InvalidData,
            "an oversized declared chunk must be rejected as too-large, not awaited"
        );
        // Nothing of the (absent) payload was buffered: the rejection used the
        // declared size, not the data, so the buffer holds no chunk bytes.
        assert!(framed.buf.is_empty(), "no chunk payload should have been buffered");
    }

    // read_head rejects a head that grows past its limit without a CRLFCRLF.
    #[tokio::test]
    async fn read_head_rejects_oversized_head() {
        use std::io::Cursor;
        // 100 bytes of header with no terminating blank line, limit 16.
        let raw = vec![b'a'; 100];
        let mut src = Cursor::new(raw);
        let err = read_head(&mut src, 16).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    // Finding F (slow-loris): a client that opens a connection and dribbles
    // nothing (a head that never completes) must be cut by the read deadline,
    // not pin a task forever. We wrap read_head in a short timeout, exactly as
    // handle_conn does with CLIENT_READ_TIMEOUT, over a reader that pends
    // forever, and assert the timeout fires.
    #[tokio::test]
    async fn read_head_times_out_on_a_stalled_client() {
        use std::pin::Pin;
        use std::task::{Context as TaskCtx, Poll};
        use tokio::io::{AsyncRead, ReadBuf};

        // A reader that never yields data and never closes: Poll::Pending forever.
        struct Stalled;
        impl AsyncRead for Stalled {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut TaskCtx<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
        }

        let mut s = Stalled;
        let res = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            read_head(&mut s, MAX_HEAD_BYTES),
        )
        .await;
        assert!(res.is_err(), "a stalled head read must hit the deadline, not hang");
    }

    // A clean close before any byte is a graceful end (None), not an error:
    // a client that connects and disconnects without a request.
    #[tokio::test]
    async fn read_head_clean_close_is_none() {
        use std::io::Cursor;
        let mut src = Cursor::new(Vec::<u8>::new());
        let out = read_head(&mut src, 4096).await.unwrap();
        assert!(out.is_none());
    }

    // A close *after* partial head bytes but before CRLFCRLF is a mid-message
    // truncation and must surface as UnexpectedEof, not be silently accepted.
    #[tokio::test]
    async fn read_head_closed_mid_head_is_eof() {
        use std::io::Cursor;
        let mut src = Cursor::new(b"GET / HTTP/1.1\r\nHost: x".to_vec()); // no blank line
        let err = read_head(&mut src, 4096).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    // A Content-Length body that is truncated (stream ends early) must error,
    // not return a short body the inspector would judge as complete.
    #[tokio::test]
    async fn length_body_closed_mid_message_is_eof() {
        use std::io::Cursor;
        // Declares 10 bytes, delivers 4 then EOF.
        let mut src = Cursor::new(b"ABCD".to_vec());
        let mut framed = Framed::new(Vec::new(), &mut src);
        let err = read_body(&mut framed, Framing::Length(10), 1024).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    // A chunked body cut off before the terminating zero-chunk must error.
    #[tokio::test]
    async fn chunked_body_closed_mid_message_is_eof() {
        use std::io::Cursor;
        // First chunk announces 4 bytes but the stream ends after 2.
        let mut src = Cursor::new(b"4\r\nWi".to_vec());
        let mut framed = Framed::new(Vec::new(), &mut src);
        let err = read_body(&mut framed, Framing::Chunked, 1024).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    // Origin-form request with no Host header has no resolvable authority and
    // must be rejected (the handler turns this into a 400). Proven at the
    // resolver, which is the unit that makes the decision.
    #[test]
    fn origin_form_without_host_is_unresolvable() {
        assert!(resolve_http_target("/v1/models", None).is_none());
    }

    // Unusual (non-default) ports survive target resolution in both forms, so
    // the proxy forwards to the right place rather than defaulting to 80.
    #[test]
    fn unusual_ports_are_preserved() {
        let (h, p, _) = resolve_http_target("http://api.demo.com:8443/x", None).unwrap();
        assert_eq!((h.as_str(), p), ("api.demo.com", 8443));
        let (h2, p2, _) = resolve_http_target("/x", Some("api.demo.com:31337")).unwrap();
        assert_eq!((h2.as_str(), p2), ("api.demo.com", 31337));
        assert_eq!(parse_authority("api.demo.com:8443"), Some(("api.demo.com".to_string(), 8443)));
    }
}
