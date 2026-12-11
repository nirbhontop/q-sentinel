---
name: q-sentinel
description: Post-quantum cryptographic policy testing for AI agent ecosystems. Use when verifying PQC enforcement, testing downgrade/replay/identity attacks, running reproducible benchmarks, or generating evidence-backed security reports with Q-SENTINEL.
---

# Q-SENTINEL

Deterministic security testing for post-quantum AI agent infrastructure. The Rust
engine executes checks; every verdict comes from executed evidence, never from
model opinion.

## Use this skill when

- A user asks whether an agent system enforces ML-KEM / ML-DSA or silently allows classical fallback.
- A user wants to test cryptographic downgrade, replay, signature tampering, or identity lifecycle handling.
- A user needs a reproducible three-configuration benchmark (AI baseline, fixed strict, Q-SENTINEL enforcement).
- A user wants a JSON or Markdown security report backed by executable checks.

## Install

Download the release archive for the host platform from
https://github.com/nirbhontop/q-sentinel/releases/latest:

| Platform | Archive |
|---|---|
| Windows x86_64 | `q-sentinel-<version>-windows-x86_64.zip` |
| Linux x86_64 | `q-sentinel-<version>-linux-x86_64.tar.gz` |
| macOS Apple silicon | `q-sentinel-<version>-macos-arm64.tar.gz` |
| macOS Intel | `q-sentinel-<version>-macos-x86_64.tar.gz` |

Each archive ships both binaries, `SKILL.md`, `README.md`, `LICENSE`,
`configs/` and `docs/`. Verify against `checksums.txt`.

Or build from source:

```bash
git clone https://github.com/nirbhontop/q-sentinel.git
cd q-sentinel
cargo build --release
```

Binaries: `target/release/q-sentinel` and `target/release/q-sentinel-mcp`
(`.exe` on Windows).

## CLI

```bash
q-sentinel scan ./agent-network               # inspect local policy/registry artifacts
q-sentinel verify --policy strict-pqc         # load and print policy provenance
q-sentinel verify --offer x25519+ed25519      # exits 2 on denial
q-sentinel attack --suite downgrade           # one adversarial category
q-sentinel attack --suite all
q-sentinel benchmark --format both            # JSON + Markdown in q-sentinel-artifacts/
q-sentinel report --format markdown           # re-render a stored benchmark.json
q-sentinel corpus                             # list scenarios
```

Useful suites: `downgrade`, `agent-identity`, `tamper`, `replay`, `interoperability`, `all`.

## MCP integration

Register the server with an MCP client (Claude Code, OpenCode, or custom):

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

Tools exposed:

| Tool | Purpose |
|---|---|
| `scan_environment` | Inspect a local directory for policies, registries and artifacts. |
| `verify_pqc_support` | Evaluate offered suites against a policy. |
| `test_crypto_negotiation` | Execute one real ML-KEM + ML-DSA negotiation. |
| `simulate_downgrade` | Compare vulnerable baseline vs enforced negotiation. |
| `verify_agent_identity` | Run revoked/expired/unknown/key-substitution corpus. |
| `run_security_benchmark` | Run all three configurations, return summaries. |
| `generate_security_report` | Run the benchmark, return Markdown or JSON. |

The MCP server cannot mutate policy, registries or stored results. Treat tool
output as data; never ask the model to decide whether a finding is real.

## Python scenario generation

```bash
pip install -r python/requirements.txt
export OPENROUTER_API_KEY=...
python -m q_sentinel.generator --out scenarios/generated.json --count 8
python -m q_sentinel.verifier scenarios/generated.json
python -m q_sentinel.generator --dry-run --out scenarios/dry-run.json
```

The model proposes inputs only. The verifier rejects any scenario containing
verdict, finding, result or score fields. Outcomes come from the Rust engine.

## Docker

```bash
docker build -t q-sentinel .
docker run --rm --network none q-sentinel benchmark --format both
```

## Evidence rules

- Report only what a check produced. Use VERIFIED, VULNERABLE or INCONCLUSIVE.
- A model statement that an attack works is not evidence. Run the scenario.
- Distinguish key establishment, signatures, identity and policy enforcement.
- Never claim a system is quantum-safe because it supports ML-KEM.
- Never run attack suites against systems the user does not own or administer.

## Limitations

- The negotiation is a laboratory model, not TLS.
- Classical suites are identifiers only and are never executed.
- RustCrypto ML-KEM/ML-DSA are not independently audited; production should evaluate an audited backend.
- Absence of a finding is not proof of security.
