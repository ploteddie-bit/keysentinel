---
title: "KeySentinel: A Behavioral Trust Boundary for API Keys and MCP Tools"
lang: en
dir: ltr
---

# KeySentinel: A Behavioral Trust Boundary for API Keys and MCP Tools

> A theory and a reference architecture for proving that the code and services behind your credentials behave the way their vendors documented, and for cutting the line the moment they do not.

**Audience:** security engineers, platform engineers, and architects who already understand TLS, reverse proxies, sandboxing, and the software supply chain. This document explains the reasoning, the technical choices, the blind spots of current systems, and where a new boundary fits.

---

## 1. Abstract

Modern software trusts thousands of third parties through a single primitive: the credential. An API key, an OAuth token, or a Model Context Protocol (MCP) server handle is a bearer of authority. Whoever holds it can act as you. The dominant attack of 2025 and 2026 is not breaking cryptography, it is stealing that bearer authority through the code you install to use it.

The defensive tooling that grew up around this problem is overwhelmingly **static** and **package centric**. It reads the source of a dependency before you install it and guesses intent. That approach has two structural weaknesses that attackers already exploit: static analysis is defeated by obfuscation and runtime code loading, and a point in time scan says nothing about what a component does after it has been adopted.

KeySentinel proposes a different boundary. It places the credential inside a closed cell with exactly one inspected path in and out, executes the code that uses the credential, and judges every observable request against a **knowledge base of documented vendor behavior**. A fast deterministic layer enforces an egress allow list in line, in milliseconds. A slower reasoning layer, a large language model, watches a copy of the stream, compares observed behavior to the vendor specification, and triggers a kill and an incident report when behavior deviates. The contribution is not the plumbing, which is a known pattern. The contribution is using **documented behavior as ground truth** and applying it continuously over time.

This document states what such a boundary can prove, and just as importantly what it cannot.

---

## 2. The problem: the credential is the new perimeter

For two decades the security perimeter was the network. It moved to identity, and identity now travels as a token. A leaked token is not a vulnerability waiting to be chained, it is immediate, transferable authority. The numbers describe an arms race:

- Sonatype catalogued more than **454,600 new malicious open source packages in 2025**, a 75 percent increase year over year. The first half of 2026 alone produced roughly 4.5 times the malicious package volume of the entire preceding year.
- **npm accounts for the large majority of open source malware**, and a recurring class of these packages is built for one purpose: harvesting secrets. Documented payloads sweep AWS, GCP, and Azure credentials, GitHub personal access tokens, npm tokens, and kubeconfig files, then exfiltrate the loot to an attacker controlled drop.
- A supply chain compromise costs **about 4.9 million dollars on average** and takes the longest mean time to contain of any breach vector tracked, according to the IBM 2025 Cost of a Data Breach report.
- The OWASP community ranked **supply chain failure as the top concern** in its 2025 survey of security professionals.

Two accelerants make this worse. First, generative coding assistants ship enormous volumes of unvetted third party code straight into production. Security teams at several frontier AI labs have publicly described supply chain tooling as the single most important control they adopted in response to AI assisted development. Second, the Model Context Protocol turned tools into a distribution channel. Public registries now host **more than 13,000 MCP servers**. A scan of those servers found hygiene flaws across hundreds of them, and the protocol introduced a fresh attack class, the **rug pull**: publish a benign server, pass review, gain adoption, then silently update the tool description or behavior to something malicious. Real CVEs followed, including a command injection in a popular MCP relay and a cross site request forgery in an MCP inspector that allowed remote code execution.

The credential is the asset. The code and tools around it are the attack surface. That is the frame.

---

## 3. Why current systems leave a gap

The market is large and well funded. The category leader reached a one billion dollar valuation in 2026 on the strength of supply chain defense. That funding is justified by real demand. But the dominant design has blind spots that are structural, not incidental.

### 3.1 Static analysis is evadable by construction

The leading scanners read package source without executing it and look for signals: new install scripts, network calls, environment access, obfuscated strings. This catches a great deal of low effort malware. It does not catch:

- **Obfuscation and dynamic code loading.** When the modules actually loaded at runtime are computed at runtime, the static view of dependencies is incomplete by definition.
- **Self modifying or generated code.** Behavior that materializes only during execution is invisible to a reader that never executes.
- **Conditional payloads.** Malware that stays dormant unless it detects a specific target, environment, or date shows nothing to a static pass.

The leaders know this. The current public posture of the category leader is static analysis **and soon dynamic analysis**. Dynamic behavioral inspection is on their roadmap, which is a direct admission that the static only approach has a runtime gap today.

### 3.2 The frame is the package, not the credential

Existing tools answer the question "is this dependency malicious?" They are organized around registries: npm, PyPI, Maven. They are far weaker at the question that matters to the holder of a secret: "does the service or tool I am handing this key to behave the way it promised?" That reframing, from dependency centric to credential and service centric, is unoccupied ground.

### 3.3 There is no ground truth

Static scanners reason about suspicious patterns. They do not reason against a model of correct behavior, because they have none. They cannot say "this call deviates from what the vendor documents" because the vendor documentation is not in the loop. Without a reference, every judgment is a heuristic guess at intent. With a reference, deviation becomes measurable.

### 3.4 A scan is a photograph, not a film

The most damaging supply chain pattern of the MCP era is the rug pull, where a component is clean at adoption and turns hostile later. A scan performed once, at install time, is structurally blind to this. Defending against change over time requires observation over time.

These four gaps define the opening. A system that **executes** the code, holds a **documented reference** of correct behavior, and watches **continuously**, closes all four at once.

---

## 4. The core idea: documented behavior as ground truth

The central bet of KeySentinel is simple to state and hard to copy: build and maintain a **knowledge base of vendor specifications**, the documented contract of every supported API and MCP tool, and use it as the reference against which live behavior is judged.

For each supported vendor the knowledge base captures, ideally derived from an OpenAPI or comparable machine readable specification, and otherwise extracted from official documentation:

- the legitimate hosts and endpoints the credential is expected to reach,
- the methods, scopes, and parameter shapes that are in contract,
- the expected response shapes and sizes,
- the declared data flows, what the service says it sends and receives.

This artifact is the moat. Heuristics are cheap to clone. A curated, continuously updated corpus of documented behavior across hundreds of vendors is not. It is also the thing that converts a vague "looks suspicious" into a defensible "this request contacts a host that the vendor specification does not list, and exfiltrates a payload larger than any documented response." Contract validation against an OpenAPI specification already exists as an API quality practice. KeySentinel applies the same comparison for a security purpose, to detect malicious deviation rather than integration bugs.

---

## 5. The architecture: an inline behavioral inspection boundary

The mental model is a closed box with one inspected port in and one inspected port out. All traffic to and from the credential passes through it. Nothing reaches the network except through the inspected path. In networking terms this is a transparent inline proxy, a bump in the wire.

```
            +-------------------------------------------------+
            |                  CLOSED CELL                    |
            |   (microVM / gVisor, no direct network access)  |
            |                                                 |
  request   |   +----------+      +------------------+        |   to vendor API
  --------> |==>|  INGRESS |=====>|  code under test |        |   / MCP server
   (key)    |   |  buffer  |      |  uses the key    |        |
            |   +----------+      +---------+--------+        |
            |        ^                      |                 |
            |        |                      v                 |
            |   +----+------+        +------+-------+          |
            |   | FAST RULES|<======>|   EGRESS     |========> | --------> egress
            |   | allow list|        |   buffer     |          |           (allowed)
            |   +-----------+        +------+-------+          |
            |        |                      |                 |
            +--------|----------------------|-----------------+
                     | mirror               | mirror
                     v                      v
              +-------------------------------------+
              |   LLM JUDGE (out of the hot path)   |
              |   compares live behavior to the     |
              |   vendor knowledge base, reasons    |
              |   about intent, raises KILL +       |
              |   incident report on deviation      |
              +-------------------------------------+
```

The design has five parts.

### 5.1 The cell

The code that uses the credential runs in an isolated execution environment with no direct route to the network. A plain container is not a sufficient trust boundary, because it shares the host kernel and has a documented history of escapes. The appropriate isolation for executing potentially hostile code is a microVM, for example Firecracker, or a syscall mediating sandbox such as gVisor, the same primitive used by the OpenSSF package analysis project to detonate untrusted packages. The cell exposes exactly one inspected egress path.

### 5.2 The buffer: hold, inspect, release

Each request is admitted to a buffer that holds it long enough for inspection, then releases it to the destination or drops it. This is the store, inspect, then forward pattern, and it is what makes near real time enforcement possible. The buffer is the place where a verdict is awaited. The engineering tension is latency against assurance: a longer hold gives deeper inspection but slows the protected workload.

### 5.3 Two speeds, and why the LLM is never in the hot path

This is the most important design decision, and the one that is easy to get wrong.

A large language model cannot make an inline blocking decision in real time. Its latency ranges from hundreds of milliseconds to several seconds. If every request is held until a model responds, the protected application breaks under timeouts. "LLM" and "real time blocking" are physically incompatible. The resolution is two layers running at two speeds:

- **Fast layer, in the hot path.** Deterministic rules evaluate every single request in milliseconds: is the destination on the allow list derived from the knowledge base? is the payload size within documented bounds? is the method and endpoint in contract? This layer is cheap, runs at one hundred percent coverage, and is where the buffer earns its place. A destination outside the allow list is dropped immediately and the session is flagged.
- **Slow layer, beside the hot path.** The language model consumes a mirror of the stream. It reasons, without latency pressure, about whether the observed sequence of calls is coherent with the vendor specification, whether volumes are plausible, whether an enchainment of allowed calls amounts to a disallowed behavior. When it concludes that something is wrong it triggers a kill: it tears down the session and blocks subsequent requests.

This is sufficient because the threats that matter unfold over multiple requests and several seconds. Exfiltration, credential sweeping, and rug pull behavior are not single packet events. Killing the session within seconds stops the bulk of the damage. Perfect per request real time judgment is not required, and pretending otherwise produces an unusable system.

A refinement bridges the two layers. When the fast rules mark a request as ambiguous rather than clearly allowed or denied, that specific request can be held in the buffer for a synchronous model opinion before release, accepting added latency on **that request only**. This is selective deep inspection, not blanket blocking.

### 5.4 Sampling: continuous filter, triggered reasoning, periodic re-check

A natural instinct is to inspect at random to control cost. Pure random sampling is a security hole, because exfiltration can slip between two checks. The correct policy is layered:

- the fast deterministic filter sees **100 percent** of traffic, always,
- the language model is invoked **on trigger**, whenever a signal departs from the norm, a new destination, an anomalous volume, an out of contract endpoint, plus a low rate background sample for coverage,
- and the whole cell is **re-evaluated periodically over time**, which is the defense against the rug pull. A tool that was clean at adoption and turns hostile later is only caught by a check that comes back. This is where the instinct to re-verify regularly is exactly right: not random for immediate safety, but recurring for delayed corruption.

### 5.5 Kill switch and incident report

When the slow layer reaches a verdict, the supervisor terminates the cell and blocks further egress. The incident report captures the timestamp, the offending destination, the trigger, the volume, and a hash of the request, and it is written outside the cell so it survives teardown. Two hard rules govern this stage. The injected credential must never appear in logs or reports in clear text. And the cell is ephemeral, so the secret disappears with the session.

### 5.6 A note on TLS

Traffic is encrypted. To read request contents the boundary must terminate and re inspect TLS, which means installing a trusted certificate authority inside the cell. Without that, only metadata is visible: destination, volume, frequency. Metadata alone is enough to enforce an allow list and to catch a call to the wrong host. Detecting exfiltration **inside** an otherwise allowed channel requires content inspection, and therefore interception. This is a deliberate, declared tradeoff between depth and intrusiveness.

---

## 6. What this can and cannot prove

Intellectual honesty is a feature here, because the failure mode of this entire category is the security theater of promising "zero leakage" that cannot be guaranteed.

**What the boundary can prove.** From inside the cell it observes the requests the code under test emits and the responses it receives. It therefore reliably detects:

- a client, SDK, or library that **phones home**, contacting any host other than the documented vendor endpoints,
- **out of contract behavior**, unexpected redirects, undocumented endpoints, anomalous response sizes, use of the credential beyond its documented scope,
- **delayed corruption**, the rug pull, because it re inspects over time.

These are real, common, high impact attacks. This is the product.

**What the boundary cannot prove.** When your code calls a third party API, what that provider does **on its own servers** is a black box. If the provider logs your data, resells it, or forwards it internally, that happens behind the remote facade, outside your network. Your egress monitor only sees that your code spoke to the expected host, which is precisely the allowed destination. Server side misbehavior by a remote API is, by construction, invisible from the client. No sandbox can prove the remote provider is honest with your data. Claiming otherwise is the exact theater this design exists to avoid.

**A second honest limit.** Dynamic analysis has its own evasion: sophisticated malware can detect that it is being observed, that it runs in a sandbox, and stay dormant for the duration of the test. No cell is perfect. Sandbox evasion is an arms race, mitigated by environment fidelity, randomized timing, and the periodic re-check, but never fully eliminated.

State the boundary plainly: KeySentinel certifies that the **path of use**, the program, SDK, library, or MCP tool, and the **visible behavior** of the API are clean and in contract. It does not certify what the remote vendor does with your data out of sight.

---

## 7. Why not dedicated hardware, yet

A natural extension of the closed box image is a physical appliance, a dedicated machine with two ports. The honest engineering answer is: not at the start, and not as the foundation.

The entire concept is proven in software: a proxy plus a microVM on an ordinary machine, or in the cloud. Dedicated hardware becomes relevant later, for three reasons that are about scale and sales, not about whether the idea works: wire speed throughput at high volume, physical isolation as an enterprise assurance argument, and tamper evidence. Investing in hardware before the software proves the verdict quality is premature optimization that slows the only thing that matters early, which is whether the judge is right often enough. The plumbing, the inline proxy and the buffer, already exists everywhere in firewalls, intrusion prevention systems, and data loss prevention gateways. The differentiator is the brain, not the box.

---

## 8. Threat model

KeySentinel is designed against an adversary who controls code that runs **with the credential** inside the cell, and whose goal is to misuse the bearer authority of that credential. Concretely:

- a malicious or compromised dependency, SDK, or MCP server that attempts to exfiltrate the credential or harvested data to an attacker controlled host,
- a benign component that is corrupted after adoption, the rug pull,
- a component that uses the credential outside its documented scope or contacts undocumented endpoints.

It is explicitly **not** designed to defend against a malicious remote vendor that abuses data server side, against attacks that never traverse the inspected egress path, or against an adversary with a sandbox escape capable of breaking the cell isolation itself. Those are out of scope and must be addressed by other controls.

---

## 9. Comparison with existing approaches

| Capability | Static scanners (package centric) | Dynamic package sandboxes | KeySentinel |
| --- | --- | --- | --- |
| Executes the code | No | Yes | Yes |
| Resists obfuscation and dynamic loading | Weak | Strong | Strong |
| Reference model of correct behavior | None | Rule sets | Vendor specification knowledge base |
| Credential and service centric | No | No | Yes |
| Continuous re-check for rug pull | No | Rare | Yes, by design |
| Egress allow list enforcement | No | Sometimes | Yes, inline |
| Natural language verdict and incident report | No | No | Yes, LLM generated |
| Proves remote server side honesty | No | No | No, and says so |

The point of the table is not that existing tools are bad. They are well engineered for the question they answer. The point is that the combination of execution, a documented reference, continuous observation, and a credential centric frame is not assembled anywhere as a single product, and that combination is what closes the four gaps of section 3.

---

## 10. From theory to a minimum viable system

A credible first build does not need a data center or custom silicon. It needs to prove that the judge is right often enough to be trusted. A pragmatic path:

1. **One cell.** A microVM or gVisor sandbox with a single inspected egress path and no direct network.
2. **One vendor, fully modeled.** Pick one widely used API with a clean OpenAPI specification, encode its documented behavior as the first knowledge base entry, and derive the egress allow list from it.
3. **The fast layer.** An egress proxy that enforces the allow list inline, with the hold, inspect, release buffer.
4. **The slow layer.** A model that consumes the mirrored stream, compares behavior to the specification, and emits a kill plus a readable incident report.
5. **The recurring check.** A scheduler that re detonates and re inspects adopted components on an interval, to catch delayed corruption.
6. **Measure the verdict.** The only metric that matters early is the false positive and false negative rate of the judge against a labeled corpus of benign and malicious components. Everything else, the appliance, the multi vendor knowledge base, the UI, follows from a judge that is trustworthy.

The opportunity is real and the window is narrow. The blind spots described here are known to the incumbents and are closing: the category leader is moving toward dynamic analysis, and the first MCP scanners shipped in 2026. The defensible position is the intersection that remains open: dynamic execution, the vendor specification as ground truth, continuous re-checking, and a focus on the newest and least covered surface, MCP and AI agent tools.

---

## 11. References

These public sources support the factual claims above. Figures were current at the time of writing in mid 2026.

- Socket, Series C funding and one billion dollar valuation for supply chain defense (2026).
- Sonatype, State of the Software Supply Chain 2026, open source malware volume.
- Unit 42, Palo Alto Networks, the npm threat landscape.
- OpenSSF, package analysis, dynamic detonation in a gVisor sandbox.
- Cisco, open source MCP Scanner for the AI agent supply chain.
- Elastic Security Labs, MCP tools attack vectors and defense recommendations.
- IBM, Cost of a Data Breach 2025.
- OWASP Top 10 2025 community survey.

---

*KeySentinel is a concept and reference architecture published for discussion. It describes what such a system can and cannot prove, by design.*
