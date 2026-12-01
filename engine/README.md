# KeySentinel engine

A behavioral trust boundary for API keys and MCP tools. KeySentinel runs the
code that holds a credential inside a cell with exactly one inspected path in
and out, and judges every observable request against a knowledge base of
documented vendor behavior. A fast deterministic layer enforces an egress
allow-list in the hot path, on 100 percent of traffic, in microseconds. A
slower reasoning layer (deterministic by default, or an LLM) watches a mirror
of the stream, compares behavior to the vendor contract, and fires a kill
switch plus an incident report when behavior deviates.

The full theory, the threat model, and the boundary of what this can and cannot
prove are in the article: [`../content/article.en.md`](../content/article.en.md).

This crate is the reference engine: the inline inspection proxy, the cell
supervisor, the periodic re-check (the rug-pull defense), the slow-layer judge,
and an optional deep-TLS inspection mode.

## Build

Default build (no network and no running LLM required, the deterministic judge
is the default):

```
cargo build
cargo test
```

Optional deep-TLS inspection (man-in-the-middle with a local CA):

```
cargo build --features mitm
```

Features:

- `llm` (on by default): the slow-layer judge can call an Ollama or
  OpenAI-compatible chat endpoint. With the feature off, the deterministic
  judge is used and no network is touched.
- `mitm` (off by default): terminate and re-inspect TLS with a local CA, for
  content inspection of HTTPS. Pulls in rustls, tokio-rustls, and rcgen.

## Quickstart

Point the protected code at the proxy and inject the credential. The value of
the credential is read from `KS_INJECT_KEY` at launch and is never written to a
log or an incident report in clear text. Name the variable the cell should
receive it under in `[key]` of the config (for example `OPENAI_API_KEY`):

```
KS_INJECT_KEY="sk-..." \
  keysentinel run --config keysentinel.toml -- curl https://api.openai.com/v1/models
```

What happens: KeySentinel binds the proxy, exports `HTTP(S)_PROXY` (and the
lowercase and `ALL_PROXY` spellings) into the child, injects `OPENAI_API_KEY`,
runs the command, and exits with the command's exit code. A request to a host
that no vendor spec documents is denied (fail-closed) and an incident is
written under `incidents/`.

Run the proxy on its own (point other processes at it via `HTTP_PROXY`):

```
keysentinel proxy --config keysentinel.toml
```

Check the configuration and the loaded knowledge base, then exit:

```
keysentinel validate --config keysentinel.toml
```

## Configuration reference

Configuration is a TOML file (default `keysentinel.toml`). Relative `specs_dir`
and `incidents_dir` resolve against the config file's directory. A documented
template ships at the engine root.

| Key | Meaning |
| --- | --- |
| `listen` | Address the proxy binds (the cell is pointed here). |
| `mode` | `tunnel` (default, metadata plus allow-list on HTTPS) or `mitm` (deep TLS inspection, needs `--features mitm`). |
| `enforcement` | `block` (default, drop denied requests in the hot path) or `observe` (record only). |
| `specs_dir` | Directory of vendor spec JSON files (the allow-list ground truth). |
| `incidents_dir` | Where incident reports are written (outside the cell). |
| `selective_deep_inspection` | Hold an ambiguous request for a synchronous slow-layer opinion before release. |
| `judge_timeout_ms` | Maximum hold time for that opinion. |
| `[judge].kind` | `none`, `deterministic` (default, no network), or `ollama` (needs `llm`). |
| `[judge].url`, `[judge].model` | LLM endpoint and model (Ollama style). |
| `[judge].escalate_on` | Minimum severity that fires the kill switch (`clean`, `suspicious`, `malicious`). |
| `[sampling].background_every` | Send one in N clearly-allowed transactions to the slow layer for coverage (0 disables). |
| `[sampling].recheck_interval_secs` | How often the re-check runs (the rug-pull defense). |
| `[key].env` | Environment variable name the injected credential is exposed under (value comes from `KS_INJECT_KEY`). |

### Vendor specs

Each spec is a JSON file in `specs_dir`. It is a hand-written distillation of an
OpenAPI document: allowed hosts, in-contract endpoints, and payload bounds. See
`specs/httpbin.json` (used by the tests) and `specs/openai.json` (a realistic
sample). Path patterns support `{param}` for a single segment and a trailing `*`
for the remainder. The most specific documented byte bound wins (endpoint over
vendor). An optional `ports` array documents the ports the credential may reach
(when omitted it defaults to `[80, 443]`); a request to an allowed host on a
port not listed is denied (fail-closed), so a CONNECT to `host:4444` on an
otherwise allowed host does not slip through.

## The honest boundary

This is stated plainly because the failure mode of this whole category is the
security theater of promising "zero leakage" that cannot be guaranteed.

What KeySentinel can prove, from inside the cell, for a client that routes its
egress through the proxy (see the limitation below):

- a client, SDK, or tool that phones home, contacting any host other than the
  documented vendor endpoints (caught in both modes by the allow-list, provided
  the client honors the proxy and does not open a direct socket),
- out-of-contract behavior: undocumented endpoints, anomalous request and
  response sizes, use of the credential beyond its documented scope,
- delayed corruption (the rug pull), because the cell is re-inspected over time.

### Limitation: the MVP cell does not isolate the network

This is the most important caveat, stated up front. In this MVP the cell is a
child process whose egress is steered through the proxy only by the standard
`*_PROXY` environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and
their lowercase spellings). That steering is cooperative: it works for clients
that honor those variables (curl, Python requests, most language HTTP stacks and
SDKs). It does NOT isolate the network. Code that ignores the proxy variables (a
raw socket, `curl --noproxy '*'`, a statically linked or custom-resolver binary)
reaches the network directly and unobserved, bypassing the proxy, the
allow-list, the judge, and the kill switch. In other words, the current cell is
an observability tool for cooperative clients, not a containment boundary for
adversarial code. Real isolation (a Linux network namespace, gVisor, or a
Firecracker microVM with no route to the network except the inspected egress
port, per article section 5.1) is the planned next step and is not implemented
here. Do not rely on the MVP cell to contain a hostile process.

What each mode sees:

- Tunnel mode (default): metadata plus the allow-list. On an HTTPS CONNECT the
  destination host is checked against the knowledge base and the bytes are then
  tunneled opaquely. The proxy sees the destination, the volume, and the
  frequency, not the request contents. This is enough to enforce the allow-list
  and to catch a call to the wrong host.
- MITM mode (`--features mitm`): deep inspection. TLS is terminated with a local
  CA the cell trusts, the request contents are read, the fast policy is applied
  to the decrypted request, and a fresh, fully validated TLS connection is made
  to the real upstream. This is the depth-versus-intrusiveness tradeoff: it
  requires the cell to trust the generated CA (written under the configured CA
  directory on first run, with the private key never logged).

What KeySentinel cannot prove: what the remote vendor does with your data on its
own servers. If the provider logs it, resells it, or forwards it internally,
that happens behind the remote facade, outside your network, and is invisible
from the client by construction. A sophisticated payload can also detect that it
is being observed and stay dormant for the duration of a test. Sandbox evasion
is an arms race, mitigated by the periodic re-check, never fully eliminated.

KeySentinel certifies that the path of use (the program, SDK, library, or MCP
tool) and the visible behavior of the API are clean and in contract. It does not
certify what the remote vendor does with your data out of sight.
