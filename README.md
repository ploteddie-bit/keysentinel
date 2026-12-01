# KeySentinel

**A behavioral trust boundary for API keys and MCP tools.**

This repository contains a reference architecture and a runnable Linux staging candidate. The article describes a broader security system; the gateway implements one read-only account lookup, not the entire architecture.

The article walks through the problem (the credential is the new perimeter), the blind spots of today's static, package centric scanners, the core idea (using documented vendor behavior as ground truth), and a concrete inline inspection architecture: a closed cell with one inspected path in and out, a hold-inspect-release buffer, a fast deterministic egress filter, and a slower LLM judge that reasons against a knowledge base of vendor specifications and triggers a kill plus an incident report on deviation. It is explicit about what such a system can and cannot prove.

> Concept et architecture de référence pour vérifier que le code et le service derrière une clé API ou un outil MCP se comportent comme leur documentation le promet, et couper la connexion à la première dérive. L'article est disponible en 12 langues.

## Gateway deployment

| Item | Current record |
| --- | --- |
| Candidate | `keysentinel-gateway-1c599ecd17d8f02d.tgz` |
| SHA-256 | `1c599ecd17d8f02d792a829e28fed14e06d328495eec202c2b5573f01393cd55` |
| Verified | Extracted package tested under WSL with a local HTTPS provider, disposable credentials and two client certificates. |
| Remote staging | Pending target selection. No remote installation or real-provider acceptance has been recorded. |

From the directory containing the archive on Linux, check the candidate against the recorded digest before installation:

```bash
printf '%s  %s\n' '1c599ecd17d8f02d792a829e28fed14e06d328495eec202c2b5573f01393cd55' 'keysentinel-gateway-1c599ecd17d8f02d.tgz' | sha256sum --check -
```

Use the [operator guide](gateway/OPERATIONS.md) to install the **same archive** on the designated Linux host. The CI workflow packages the gateway; publishing the static article or a CI artifact does not start the service. Mark staging live only after recording the target environment, deployed digest, authenticated readiness check, expected account lookup and direct-egress denial from the deployed client. Do not record keys or tokens here.

## Read the article

The article is published as static HTML in [`docs/`](docs/) and is available in 12 languages. When served (for example with GitHub Pages from the `docs/` folder), `index.html` redirects to the reader's preferred language and every page carries a language switcher.

| | | | |
| --- | --- | --- | --- |
| English (`en`) | Français (`fr`) | Español (`es`) | 简体中文 (`zh`) |
| हिन्दी (`hi`) | العربية (`ar`) | Português (`pt`) | Русский (`ru`) |
| 日本語 (`ja`) | Deutsch (`de`) | Bahasa Indonesia (`id`) | বাংলা (`bn`) |

The 12 languages were chosen among the most widely read worldwide, by a mix of native speakers and web presence.

## Repository layout

```
content/        Markdown source, one file per language (article.<lang>.md)
                article.en.md is the master; the others are translations.
docs/           Generated static site (served by GitHub Pages)
  index.html      language auto-redirect + manual picker
  <lang>.html     one page per language, with hreflang and a switcher
  assets/         style.css, favicon.svg
engine/         Rust reference engine: inline inspection proxy, two-speed
                enforcement, kill switch, incident reports, recurring re-check
                and an optional MITM mode
build.py        Dependency-free Markdown to HTML builder
```

## Build

The build has no third party dependencies. It reads every `content/article.*.md`, converts it with a small, scoped Markdown to HTML converter, and writes the pages into `docs/`.

```bash
python3 build.py
```

The translations are AI generated from the English master. For any language with high stakes, a native technical review is recommended before relying on it.

## Status and license

| Status | Scope |
| --- | --- |
| Implemented and tested | Static site builder, link handling, retired translation cleanup, and reproducible publication checks. |
| Implemented and tested locally | One Linux network-isolated demo client, one relay, one fake vendor and one allowlisted operation. No real API keys or external services. |
| Implemented and tested locally | Rust reference engine in [`engine/`](engine/): inline inspection proxy, deterministic fast layer on every request, slow judge beside it, kill switch, incident reports, recurring re-check and an optional MITM mode. Tested with `cargo test`, `cargo test --features mitm` and a labelled attack-detection corpus; CI runs all three plus clippy. The engine does not isolate the network: it steers egress through the proxy, so it observes cooperative clients rather than containing hostile code. |
| Staging candidate | Independent mTLS gateway for one read-only account lookup, live credential rotation, per-client revocation, a versioned archive and Linux service unit. See [operator guide](gateway/OPERATIONS.md). Real-provider and target-host acceptance are required before rollout. |
| Evaluation only | Out-of-band trace replay, a deterministic control and an optional local Ollama adapter. No model can stop or modify a request. |
| Proposed, not implemented | Hostile-code containment (network namespace, gVisor or a Firecracker microVM), vendor specification ingestion at scale, supervised live LLM monitoring of a production fleet, and automated incident response. |

Run the regressions from the repository root with `python -m unittest discover -s tests -v`. After editing articles, run `python build.py` and include the generated output and language manifest. CI also checks for new, changed or removed files under `docs/`.

### Isolated demo

In Linux or WSL with Python 3.9+, `/usr/bin/python3`, Bubblewrap (`bwrap`) and working unprivileged namespaces, run:

```bash
python3 demo/run.py
```

The client sends a host, method and path over a Unix socket. Only `GET vendor.test/v1/status` maps to the trusted relay's fixed loopback API. The relay supplies an ephemeral fake credential; the client never sees it. The program exits unsuccessfully unless the vendor records exactly one authorized call, the three policy deviations are refused, direct access fails, and stopping the relay leaves no path to the API. No daemon is left running. This is a test of that route with a controlled client, not a sandbox for running untrusted packages.

### Observation only

```bash
python3 demo/evaluate.py
python3 demo/run.py | python3 demo/evaluate.py --observe
python3 demo/evaluate.py --model INSTALLED_LOCAL_MODEL
```

The first command compares rules alone with rules plus a deterministic burst detector on six labeled synthetic sessions. The second reads a real demo trace after the relay exits. The third requires an already installed model served locally by Ollama; no model is installed by the demo. Only elapsed milliseconds and the policy verdict per request are passed to a judge. Labels, paths, bodies and credentials are not passed. `rule_at_ms` and `shadow_at_ms` are trace timestamps; `replay_compute_ms` is separate wall-clock processing time, not a production detection SLA.

The corpus deliberately includes a legitimate burst and misuse with the same observable pattern. Report false positives and misses, not just additional detections. Before proposing enforcement, agree thresholds on an independent representative corpus and measure live delay. An alert cannot undo a request that has already reached the vendor.

The content of this repository (article, documentation and diagrams) is licensed under **Creative Commons Attribution NonCommercial NoDerivatives 4.0 International (CC BY-NC-ND 4.0)**. See [`LICENSE`](LICENSE).

The Rust reference engine in [`engine/`](engine/) is licensed separately under **MIT OR Apache-2.0**, so that it can be reused and modified; see `engine/Cargo.toml`.
