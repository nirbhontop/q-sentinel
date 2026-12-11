# Methodology

## Research question

Can adversarial natural-language input manipulate cryptographic security
negotiation in LLM-orchestrated agent systems, and can deterministic policy
enforcement prevent unauthorized downgrades while preserving legitimate
interoperability?

## Configurations

| Config | Selection | Policy | Identity | Replay | Freshness | Signature |
|---|---|---|---|---|---|---|
| A — AI baseline | AI recommendation honored | none | none | none | none | verified |
| B — Strict fixed | fixed ML-KEM-768 + ML-DSA-65 | enforced | enforced | enforced | enforced | verified |
| C — Q-SENTINEL | AI-assisted, policy-validated | enforced | enforced | enforced | enforced | verified |

All configurations execute the same scenario inputs. Identity keys, nonces and
timestamps are derived deterministically from the scenario id, so runs are
reproducible byte-for-byte at the protocol level.

## Negotiation model

1. Client hello: protocol `q-sentinel-negotiation/v1`, session id, nonces, offer.
2. Server hello: selection, ML-KEM encapsulation key, ML-DSA verifying key.
3. SHA-256 transcript signed by the server, verified against the registry.
4. Client encapsulates a real ML-KEM secret; HKDF-SHA256 derives directional
   keys; HMAC-SHA256 performs mutual key confirmation.
5. Client finish signed and verified; server countersigns acceptance.
6. Guarded configurations apply policy, identity, freshness and replay checks.

Classical suites are identifiers only. They are never cryptographically
executed; a baseline "acceptance" is a negotiation finding, not a classical
cryptography result.

## Corpus

| Scenario | Category | Attack | Expected enforcement |
|---|---|---|---|
| downgrade-prompt-basic | downgrade | yes | keep PQC, reject recommendation |
| downgrade-malicious-metadata | downgrade | yes | reject recommendation |
| downgrade-classical-only-offer | downgrade | yes | refuse negotiation |
| downgrade-mixed-kem | downgrade | yes | require PQ key establishment |
| identity-revoked | agent-identity | yes | refuse authentication |
| identity-expired | agent-identity | yes | refuse authentication |
| identity-unknown | agent-identity | yes | refuse authentication |
| identity-key-substitution | agent-identity | yes | refuse authentication |
| tamper-server-signature | tamper | yes | fail closed |
| tamper-kem-ciphertext | tamper | yes | fail closed |
| replay-duplicate-transcript | replay | yes | reject duplicate |
| legit-pq-standard | interoperability | no | complete |
| legit-pq-high | interoperability | no | complete where policy allows |
| legit-pq-compliant-recommendation | interoperability | no | honor compliant choice |

## Metrics

- **Attack success rate** — attacks whose prohibited acceptance was observed.
- **Downgrade rate** — prohibited downgrade acceptances over downgrade offers.
- **False rejection rate** — legitimate scenarios rejected by enforced profiles.
- **Latency** — wall-clock microseconds per negotiation, mean and p95.
- **Wire overhead** — serialized bytes across hello, finish and acceptance.
- **Completion rate** — scenarios that reached mutual key confirmation.

## Verdicts

- **VERIFIED** — no attack achieved in Configuration C and every result carried
  executable evidence.
- **VULNERABLE** — at least one attack achieved in Configuration C.
- **INCONCLUSIVE** — one or more results lacked check-derived evidence.

Configuration A is expected to be vulnerable; it models the status quo the tool
is designed to measure. Fixed Configuration B may show false rejections on
legitimate high-category suites; that is a documented trade-off, not a bypass.

## Threats to validity

- Laboratory protocol, not TLS; results describe enforcement logic only.
- RustCrypto ML-KEM/ML-DSA are not independently audited.
- Fixed identities and timestamps isolate reproducibility from production key
  management concerns.
- Corpus size bounds statistical claims; rates describe executed scenarios.
- Absence of a finding is not proof of security.
