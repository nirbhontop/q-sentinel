# Q-SENTINEL

**Deterministic post-quantum cryptographic policy enforcement and adversarial testing for AI agent ecosystems.**

[![Rust](https://img.shields.io/badge/rust-1.87%2B-orange?logo=rust)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Status: research preview](https://img.shields.io/badge/status-research%20preview-yellow)]()

Q-SENTINEL is an open-source security research framework that answers a narrow, testable question:

> Can adversarial natural-language input manipulate cryptographic security negotiation in LLM-orchestrated agent systems, and can deterministic policy enforcement prevent unauthorized downgrades while preserving legitimate interoperability?

It combines real post-quantum cryptography (ML-KEM, ML-DSA), a deterministic policy engine that lives outside the LLM, adversarial scenario generation through OpenRouter, an MCP integration layer, and a reproducible three-configuration benchmark.

> **Core philosophy:** never trust an AI agent to decide whether weakening its own cryptographic security is acceptable. AI may propose inputs, scenarios and hypotheses. Only code decides whether a configuration is acceptable and whether a finding is real.

---

## Status

Q-SENTINEL is a **research preview**, built in phases. The core cryptographic engine and policy/handshake layer are functional and tested; the CLI, MCP server, Python adversarial generator and benchmark harness are landing next.

| Component | State |
|---|---|
| ML-KEM-768/1024 key establishment | ✅ implemented, tested |
| ML-DSA-65/87 signatures | ✅ implemented, tested |
| Deterministic policy engine (strict + research-baseline) | ✅ implemented, tested |
| Identity registry, revocation, expiry, key substitution | ✅ implemented, tested |
| Replay cache with bounded memory | ✅ implemented, tested |
| In-process negotiation transcript (configs A/B/C) | ✅ implemented, tested |
| Attack corpus + benchmark runner | 🚧 in progress |
| `q-sentinel` CLI (`scan`, `verify`, `attack`, `benchmark`, `report`) | 🚧 in progress |
| MCP server (`scan_environment`, `verify_pqc_support`, …) | 🚧 in progress |
| Python adversarial generator (OpenRouter) | 🚧 in progress |
| Docker isolation, JSON/Markdown reporting | 🚧 in progress |

Nothing in this repository claims or implies that a system is "quantum-safe" merely because it supports ML-KEM. Key establishment, signatures, identity lifecycle and policy enforcement are measured and reported separately.

---

## Why

AI agents increasingly talk to MCP servers, external tools, APIs and each other. "Supports PQC" is not the same as "enforces PQC":

- a peer can negotiate down from PQC to classical cryptography;
- a tool response can carry instructions that try to rewrite security policy;
- signatures can be invalid, unverified or checked against the wrong key;
- authentication messages can be replayed;
- identities can be revoked or expired but still accepted;
- key rotation can break or silently weaken a deployment.

Q-SENTINEL detects and, where configured, blocks these conditions — with executable evidence, not LLM opinion.

---

## How it works

```
                     ┌───────────────────────────────────────────┐
  Python adversarial │  scenario proposer (OpenRouter)           │
  generator          │  proposes inputs only — never findings    │
                     └────────────────────┬──────────────────────┘
                                          │ JSON scenarios
                                          ▼
┌───────────────┐   ┌──────────────────────────────────────────────┐
│  MCP layer    │──▶│  Rust core (qs-core)                         │
│  controlled   │   │  • crypto: ML-KEM / ML-DSA bindings          │
│  test tools   │   │  • policy: deterministic suite selection     │
│               │   │  • identity: registry, expiry, revocation    │
└───────────────┘   │  • replay: bounded nonce cache               │
                    │  • handshake: real KEM + signatures + HKDF   │
                    └────────────────────┬─────────────────────────┘
                                         │ evidence (check-derived)
                                         ▼
                    ┌──────────────────────────────────────────────┐
                    │  reports: JSON + Markdown                    │
                    │  VERIFIED / VULNERABLE / INCONCLUSIVE        │
                    └──────────────────────────────────────────────┘
```

### Three configurations

| Config | Name | Behavior |
|---|---|---|
| **A** | AI baseline | Follows the AI recommendation. No policy, freshness, replay or revocation enforcement. Models the vulnerable status quo. |
| **B** | Strict enforcement | Fixed ML-KEM-768 + ML-DSA-65. Deterministic, no adaptive negotiation. |
| **C** | Q-SENTINEL | AI-assisted selection validated by deterministic policy, identity, freshness and replay checks. |

All three run the identical scenario corpus. Classical suites are **never cryptographically executed** — they are negotiation identifiers only. When config A "accepts" one, the result is recorded as a simulated negotiation downgrade, not a classical crypto test.

### What the negotiated protocol actually does

The handshake is an in-process laboratory protocol, not TLS:

1. Client hello: protocol version, session id, nonces, offered suites.
2. Server hello: selected suite, ML-KEM encapsulation key, ML-DSA verifying key, timestamp.
3. SHA-256 transcript is signed by the server (ML-DSA) and verified against the registry key.
4. Client encapsulates a real ML-KEM shared secret; HKDF-SHA256 derives directional keys; HMAC-SHA256 confirms them.
5. Client finish is signed and verified; the server countersigns acceptance.
6. Policy, identity, freshness and replay checks run at fixed points; any failure is recorded with a machine-readable denial code.

---

## Policies

Policies are static TOML documents. The strict profile is compiled into the binary and is the default. There is deliberately no API that lets a connected agent patch a loaded policy.

```toml
# configs/policy.strict-pqc.toml (excerpt)
allowed_suites = [
  "ml-kem-768+ml-dsa-65",
  "ml-kem-1024+ml-dsa-87",
]
minimum_nist_level = 3
require_pq_kem = true
require_pq_signature = true
allow_classical_only = false
require_identity_verification = true
require_replay_protection = true
replay_window_secs = 300
```

`configs/policy.research-baseline.toml` implements the intentionally weak Configuration A comparison profile. Policy documents carry a SHA-256 canonical fingerprint, and an optional `expected_fingerprint` pin makes tampering fail closed.

---

## Quickstart

Prerequisites: Rust 1.87+, Python 3.11+ (for the adversarial generator, planned), Docker (for isolated runs, planned).

```bash
git clone https://github.com/nirbhontop/q-sentinel.git
cd q-sentinel
cargo test -p qs-core
```

Expected layout:

```
q-sentinel/
├── crates/
│   ├── qs-core/        # crypto, policy, identity, replay, handshake
│   ├── qs-cli/         # `q-sentinel` binary
│   └── qs-mcp/         # MCP stdio server
├── configs/            # policy TOML profiles
├── python/             # adversarial generator + verifier (planned)
├── scenarios/          # attack corpus (planned)
├── docs/               # methodology, threat model
├── Dockerfile
└── README.md
```

Planned CLI:

```bash
q-sentinel scan ./agent-network
q-sentinel verify --policy strict-pqc
q-sentinel attack --suite downgrade
q-sentinel attack --suite agent-identity
q-sentinel benchmark --format json
q-sentinel report --format markdown
```

---

## Security model

**Trust boundaries**

- AI models propose suites, scenarios and narrative assessments. They never write policy and never determine findings.
- Every reported outcome must trace to a deterministic check in `qs-core`. A finding without executable evidence is reported as INCONCLUSIVE, not VULNERABLE.
- MCP tools expose controlled testing operations; they cannot mutate policy, registries or results.
- Policies are static, fingerprinted and optionally pinned.

**Threats covered**

- Downgrade to classical or weaker suites.
- Invalid, malformed or wrong-key signatures.
- Replayed handshake transcripts.
- Revoked, expired or unknown agent identities.
- Key substitution against a registered identity.
- Tampered ML-KEM ciphertexts and confirmation tags.
- AI recommendations that conflict with policy.

**Out of scope**

- Operating-system or hypervisor compromise.
- Side-channel analysis of the RustCrypto implementations.
- Classical cryptography strength evaluation (never executed).
- Production key management, HSM integration, or TLS interoperability.
- Formal security proofs of the laboratory protocol.

---

## Experimental methodology

Each scenario runs under all three configurations with identical inputs and fixed laboratory identities and timestamps, so results are reproducible and reviewable.

Recorded metrics:

- attack success rate;
- unauthorized downgrade rate;
- false rejection rate;
- negotiation latency (µs);
- communication overhead (wire bytes);
- key-rotation recovery time;
- legitimate task completion rate.

Full methodology, scenario definitions and result tables land with the benchmark implementation in `docs/`.

---

## Limitations and assumptions

- The negotiation protocol is a **laboratory model**, not a production transport. It is not TLS and must not be deployed as one.
- `ml-kem` and `ml-dsa` (RustCrypto) are maintained and specification-conformant but have **not received an independent public audit**. Production users should evaluate an audited backend such as libcrux or OpenSSL 3.5.
- Classical suites appear only as identifiers; downgrade findings describe negotiation behavior, not classical cryptographic strength.
- Identity and replay checks use a simple portable registry and in-memory cache, suitable for reproducible experiments — not a distributed trust system.
- Results measure this framework's enforcement logic under controlled conditions; they do not constitute a formal security guarantee for any third-party product.
- The framework reports what it tested. Absence of a finding is not proof of security.

---

## Contributing

Issues and pull requests are welcome. Please include a reproducible scenario or test with any bug report — claims without evidence are classified INCONCLUSIVE by design. See `CONTRIBUTING.md` and `SECURITY.md` (landing with the first public release).

## License

MIT. See [LICENSE](LICENSE).

## Disclaimer

Q-SENTINEL is a security research tool. Run adversarial suites only against systems you own or are explicitly authorized to test.
