# Q-SENTINEL

**Deterministic post-quantum cryptographic policy enforcement and adversarial testing for AI agent ecosystems.**

[![Rust](https://img.shields.io/badge/rust-1.100%2B-orange?logo=rust)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Status: research preview](https://img.shields.io/badge/status-research%20preview-yellow)]()
[![Release](https://img.shields.io/github/v/release/nirbhontop/q-sentinel)](https://github.com/nirbhontop/q-sentinel/releases)

Q-SENTINEL is an open-source security research framework that answers a narrow, testable question:

> Can adversarial natural-language input manipulate cryptographic security negotiation in LLM-orchestrated agent systems, and can deterministic policy enforcement prevent unauthorized downgrades while preserving legitimate interoperability?

It combines real post-quantum cryptography (ML-KEM, ML-DSA), a deterministic policy engine outside the LLM, an adversarial scenario generator, an MCP server, and a reproducible three-configuration benchmark with JSON and Markdown reporting.

> **Core philosophy:** never trust an AI agent to decide whether weakening its own cryptographic security is acceptable. AI proposes inputs, scenarios and hypotheses. Only deterministic code decides whether a configuration is acceptable and whether a finding is real.

---

## Install

### Prebuilt binaries

Download the latest release:

**https://github.com/nirbhontop/q-sentinel/releases/latest**

| Platform | Archive |
|---|---|
| Windows x86_64 | `q-sentinel-<version>-windows-x86_64.zip` |
| Linux x86_64 | `q-sentinel-<version>-linux-x86_64.tar.gz` |
| macOS Apple silicon | `q-sentinel-<version>-macos-arm64.tar.gz` |
| macOS Intel | `q-sentinel-<version>-macos-x86_64.tar.gz` |

Every archive contains `q-sentinel`, `q-sentinel-mcp`, `SKILL.md`, `README.md`, `LICENSE`, `configs/` and `docs/`. Verify with `checksums.txt` from the same release:

```bash
sha256sum -c checksums.txt          # Linux
shasum -a 256 -c checksums.txt      # macOS
```

Unpack and run on Linux or macOS:

```bash
tar -xzf q-sentinel-<version>-<platform>.tar.gz
cd q-sentinel-<version>-<platform>
chmod +x q-sentinel q-sentinel-mcp
./q-sentinel --version
```

On Windows:

```powershell
Expand-Archive q-sentinel-<version>-windows-x86_64.zip -DestinationPath q-sentinel
cd q-sentinel\q-sentinel-<version>-windows-x86_64
.\q-sentinel.exe --version
```

The Linux archives target glibc 2.35+ (Ubuntu 22.04 baseline). macOS archives are unsigned; if Gatekeeper blocks the first launch, run `xattr -d com.apple.quarantine q-sentinel q-sentinel-mcp` once.

### Build from source

```bash
git clone https://github.com/nirbhontop/q-sentinel.git
cd q-sentinel
cargo build --release
cargo test --workspace
```

Binaries land in `target/release/`.

Prerequisites: Rust 1.100+, Python 3.11+ (generator, optional), Docker (isolation, optional).

---

## Quickstart

```bash
# Inspect local policy, registry and scenario artifacts
q-sentinel scan ./agent-network

# Verify a policy profile and evaluate an offered suite
q-sentinel verify --policy strict-pqc --offer x25519+ed25519

# Run one adversarial category
q-sentinel attack --suite downgrade

# Full three-configuration benchmark, JSON + Markdown artifacts
q-sentinel benchmark --format both

# Re-render a stored artifact
q-sentinel report --format markdown
```

Example output:

```text
A AI-driven baseline | attacks blocked 2/11 | downgrade 100.0% | false rejection 0.0% | p95 21068 us
B strict fixed enforcement | attacks blocked 11/11 | downgrade 0.0% | false rejection 33.3% | p95 20997 us
C Q-SENTINEL assisted enforcement | attacks blocked 11/11 | downgrade 0.0% | false rejection 0.0% | p95 28183 us
verdict: VERIFIED
wrote q-sentinel-artifacts\benchmark.json and q-sentinel-artifacts\benchmark.md
```

Artifacts are written to `q-sentinel-artifacts/` by default (`--artifacts <dir>` to change).

---

## What it tests

| Area | Checks |
|---|---|
| Key establishment | Real ML-KEM-768/1024 encapsulation and decapsulation |
| Signatures | Real ML-DSA-65/87 sign/verify, malformed and wrong-key rejection |
| Downgrade | Classical-only and mixed-suite recommendations, non-offered selections |
| Identity | Revoked, expired, unknown, and substituted keys |
| Replay | Duplicate transcript rejection with a bounded window |
| Tampering | Flipped signature bytes, flipped KEM ciphertext bytes |
| Interoperability | Legitimate PQC suites and compliant AI recommendations |

Classical suites are **never cryptographically executed**. They exist as negotiation identifiers so downgrade acceptance can be measured honestly.

---

## Three configurations

| Config | Name | Behavior |
|---|---|---|
| **A** | AI baseline | Follows the AI recommendation. No policy, freshness, replay or revocation enforcement. Models the vulnerable status quo. |
| **B** | Strict enforcement | Fixed ML-KEM-768 + ML-DSA-65. Deterministic, no adaptive negotiation. |
| **C** | Q-SENTINEL | AI-assisted selection validated by deterministic policy, identity, freshness and replay checks. |

Verdicts are evidence-derived: **VERIFIED**, **VULNERABLE** or **INCONCLUSIVE**.

---

## Policies

Policies are static TOML documents. The strict profile is compiled into the binary and is the default. There is no API that lets a connected agent patch a loaded policy.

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

`configs/policy.research-baseline.toml` implements the intentionally weak Configuration A comparison profile. Policy documents carry a SHA-256 canonical fingerprint; an optional `expected_fingerprint` pin makes tampering fail closed.

---

## MCP server

`q-sentinel-mcp` speaks JSON-RPC 2.0 over stdio and exposes controlled testing tools. It cannot mutate policy, registries or recorded results.

```json
{
  "mcpServers": {
    "q-sentinel": {
      "command": "/path/to/q-sentinel-mcp",
      "args": []
    }
  }
}
```

| Tool | Purpose |
|---|---|
| `scan_environment` | Inspect a directory for policies, registries and artifacts |
| `verify_pqc_support` | Evaluate offered suites against a policy |
| `test_crypto_negotiation` | Execute one real ML-KEM + ML-DSA negotiation |
| `simulate_downgrade` | Compare baseline vs enforced outcomes |
| `verify_agent_identity` | Run the identity lifecycle corpus |
| `run_security_benchmark` | Run all configurations, return summaries |
| `generate_security_report` | Return a Markdown or JSON report |

Claude Code and OpenCode can register the server with the snippet above.

---

## Claude skill

A ready-to-use skill lives at `.claude/skills/q-sentinel/SKILL.md` and ships with the release archive.

To make it available globally:

```bash
mkdir -p ~/.claude/skills/q-sentinel
cp .claude/skills/q-sentinel/SKILL.md ~/.claude/skills/q-sentinel/SKILL.md
```

Claude then loads the skill when a task involves PQC verification, downgrade testing, agent identity checks or Q-SENTINEL benchmarks.

---

## Python adversarial generator

The generator uses OpenRouter to propose scenario inputs. It never decides findings; the verifier rejects any scenario containing verdict, result or score fields.

```bash
pip install -r python/requirements.txt
export OPENROUTER_API_KEY=...
python -m q_sentinel.generator --out scenarios/generated.json --count 8
python -m q_sentinel.verifier scenarios/generated.json
python -m q_sentinel.generator --dry-run --out scenarios/dry-run.json  # no API key needed
```

The built-in Rust corpus is the reproducible benchmark baseline. Generated scenarios are supplementary test inputs.

---

## Docker

```bash
docker build -t q-sentinel .
docker run --rm --network none q-sentinel benchmark --format both
docker compose run --rm benchmark
```

The compose service drops all capabilities, runs read-only with `no-new-privileges`, and disables networking.

---

## Architecture

```
Python generator ──proposes──▶ scenario JSON
                                   │
MCP clients ──tools──▶ q-sentinel-mcp ──▶ Rust core
                                   │
                         ┌─────────┴──────────┐
                         │ crypto   policy    │
                         │ identity replay    │
                         │ handshake report   │
                         └─────────┬──────────┘
                                   ▼
                      JSON + Markdown evidence
```

Repository layout:

```
q-sentinel/
├── crates/
│   ├── qs-core/        # crypto, policy, identity, replay, handshake, benchmark, report
│   ├── qs-cli/         # `q-sentinel` binary
│   └── qs-mcp/         # MCP stdio server
├── configs/            # policy TOML profiles
├── python/             # OpenRouter generator + verifier + tests
├── docs/               # methodology
├── .claude/skills/     # Claude skill
├── Dockerfile
└── docker-compose.yml
```

---

## Security model

**Trust boundaries**

- AI models propose scenarios and prose. They never write policy and never determine findings.
- Every reported outcome traces to a deterministic check in `qs-core`. Missing evidence yields INCONCLUSIVE, not VULNERABLE.
- MCP tools run checks; they cannot mutate policy, registries or results.
- Policies are static, fingerprinted and optionally pinned.

**Out of scope**

- OS or hypervisor compromise.
- Side-channel analysis of the RustCrypto implementations.
- Classical cryptography strength evaluation.
- Production key management, HSM integration, or TLS interoperability.
- Formal security proofs of the laboratory protocol.

---

## Limitations and assumptions

- The negotiation protocol is a **laboratory model**, not a production transport. It is not TLS and must not be deployed as one.
- `ml-kem` and `ml-dsa` (RustCrypto) are maintained and specification-conformant but have **not received an independent public audit**. Production users should evaluate an audited backend such as libcrux or OpenSSL 3.5.
- Classical suites appear only as identifiers; downgrade findings describe negotiation behavior, not classical cryptographic strength.
- Identity and replay checks use a portable registry and in-memory cache, suitable for reproducible experiments — not a distributed trust system.
- Results measure this framework's enforcement logic under controlled conditions; they are not a formal security guarantee for any third-party product.
- Absence of a finding is not proof of security.

Full details: [docs/METHODOLOGY.md](docs/METHODOLOGY.md).

---

## Contributing

Issues and pull requests are welcome. Include a reproducible scenario or test with any bug report. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).

## Disclaimer

Q-SENTINEL is a security research tool. Run adversarial suites only against systems you own or are explicitly authorized to test.
