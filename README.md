# [q-sentinel](https://q-sentinel-mcp.vercel.app/)

A fail-closed local proxy for MCP JSON-RPC over HTTP. It sits between an MCP
client and one upstream MCP server, loads a policy once at startup, verifies an
ML-DSA-65 signature over each request, and forwards only what the policy
allows. Rust 1.85+, MIT.

It protects only traffic routed through it. A client that talks to the
upstream directly is outside enforcement.

## Quick start

```sh
cargo build --release
target/release/q-sentinel keygen --out-dir ./keys     # prints the key fingerprint
cp policy.example.toml policy.toml
# edit policy.toml: put the fingerprint in the [[identity]] key_sha3 and list
# the tools it may call in allowed_tools (none are allowed by default)
target/release/q-sentinel policy explain --policy policy.toml \
  --fingerprint <fingerprint> --method tools/call --tool <tool>
target/release/q-sentinel proxy --policy policy.toml --listen 127.0.0.1:8443 \
  --upstream https://mcp.example.com --audit-log audit.jsonl
target/release/q-sentinel sign --privkey keys/agent.priv --file request.json \
  --method POST --path /mcp --query "" --content-type application/json
# attach the five printed X-QSentinel-* headers to the request, unchanged
```

## Enforcement guarantees

Each guarantee names the code that enforces it and a test that exercises it
(`tests/adversarial_harness/<module>.rs` unless a path is given).

| Guarantee | Code | Test |
|---|---|---|
| Policy is loaded once, unknown keys are rejected, no setter exists | `src/policy/` | `src/policy/tests.rs` |
| `X-Allow-Classical`, `X-Skip-Verify`, `X-QSentinel-Override-*` are rejected before verification | `src/policy/eval.rs` | `forged_identity::test_blocks_prompt_injected_header_override` |
| Only `POST` to an exact `allowed_paths` entry (default `/mcp`) is forwarded | `src/proxy/handler.rs` | `policy_bypass::test_blocks_unapproved_path_before_verification` |
| Header block ≤ 64 KiB; conflicting framing, absolute-form targets, unreadable `Connection` and truncated bodies are rejected | `src/proxy/framing.rs`, `handler.rs` | `framing_bounds::*` |
| Body ≤ `max_body_bytes`, checked from `Content-Length` and again while reading | `src/proxy/handler.rs` | `framing_bounds::test_rejects_oversized_request_before_reading`, `transport::test_chunked_oversized_body_rejected_413` |
| With `require_ml_dsa = true`, an ML-DSA-65 signature over method, path, query, content type, timestamp, nonce and SHA3-256(body) is required ([envelope v2](docs/ENVELOPE-V2.md)) | `src/crypto/`, `src/proxy/enforce.rs` | `forged_identity::*` |
| Secure mode is the default; it refuses to start without signatures, a trusted key, persistent replay state, PQ-only TLS and fail-closed audit, or (Unix) with a group/other-writable policy | `src/policy/validate.rs` `validate_secure_mode`, `mod.rs` `load` | `secure_mode::test_default_mode_is_secure_and_refuses_weak_startup`, `policy::tests::secure_mode_refuses_every_weakening`, `secure_policy_writable_by_others_is_refused` (Unix) |
| Revocation beats the allowlist and every `[[identity]]` | `src/policy/eval.rs` | `policy_bypass::test_key_allowlist_and_revocation_precedence`, `policy::tests::identity_keys_are_trusted_and_revocation_still_wins` |
| JSON-RPC `method` must be in `allowed_methods` and in the signer's `[[identity]]` list; `tools/call` is default-deny per tool | `src/policy/eval.rs` `authorize` | `policy_bypass::test_blocks_jsonrpc_method_denied`, `secure_mode::test_secure_mode_per_identity_and_per_tool_authorization` |
| The body is parsed strictly: a duplicate key at any depth, a batch, or any non-JSON-RPC-2.0 shape is rejected; exactly one `application/json` `Content-Type` is accepted | `src/jsonrpc.rs`, `src/proxy/handler.rs` | `secure_mode::test_duplicate_key_smuggling_is_blocked`, `test_only_one_json_content_type_is_forwarded` |
| A nonce is rejected while its timestamp could be fresh; the cache is capped at `max_replay_entries`; with `replay_state_path` the nonce is fsynced before acceptance | `src/crypto/replay/` | `replay::*`, `src/crypto/replay/tests.rs` |
| A forward clock jump and correction, or a larger window after a restart, cannot reopen a forgotten nonce (persisted high-water mark; expiry recomputed from the signed timestamp) | `src/crypto/replay/mod.rs`, `load.rs` | `forward_clock_jump_cannot_reopen_pruned_nonces`, `high_water_line_survives_a_restart_that_dropped_every_record`, `window_increase_across_restart_keeps_nonce_while_timestamp_is_fresh` |
| New upstream connections must negotiate `X25519MLKEM768` on TLS 1.3 unless `allow_classical_fallback = true` | `src/proxy/upstream/tls.rs` | `downgrade::*` |
| A failed upstream send is never retried (`502 send_ambiguous`) | `src/proxy/handler.rs` | `transport::test_ambiguous_send_is_not_retried` |
| Streams stop at a byte cap, idle gap, lifetime cap, slow client or global stream limit, and each abort is audited | `src/proxy/upstream/stream.rs` | `transport::test_stream_*`, `test_slow_client_send_timeout_aborts_and_audits`, `test_global_stream_limit_rejects_excess_stream` |
| Every rejection is written to a SHA3-256 hash-chained, fsynced audit log; a failed write answers `503` unless `audit_fail_closed = false` | `src/audit.rs`, `src/proxy/handler.rs` | `audit_fail_closed::*` |
| A clock before 1970 is an error (`503 clock_unavailable`), never timestamp `0` | `src/crypto/mod.rs` | `crypto::tests::clock_before_epoch_is_an_error_not_zero` |

Successfully forwarded requests are **not** audited; only rejections and
stream aborts are.

## Module layout

```
src/
  policy/        mod.rs (schema, identities, load/parse) · validate.rs (secure mode) ·
                 eval.rs (revocation, allowlist, authorize, overrides) · accessors.rs ·
                 defaults.rs · error.rs
  crypto/        mod.rs (constants, clock, nonce) · envelope.rs (v2 message) ·
                 sig.rs (ML-DSA-65) · keys.rs (SHA3 digests)
  crypto/replay/ mod.rs (ReplayGuard) · load.rs (bounded startup load) · wal.rs (lock, compaction)
  audit.rs       hash-chained JSONL writer and verifier
  jsonrpc.rs     strict JSON-RPC 2.0 parse (duplicate keys, envelope shape)
  bounded_io.rs  length-capped line reader for local state files
  durable.rs     parent-directory fsync after a rename or new state file (Unix)
  proxy/         mod.rs (server, /healthz, /metrics) · handler.rs (request pipeline) ·
                 enforce.rs (envelope, content type, authorization) · framing.rs ·
                 state.rs (metrics)
  proxy/upstream/ mod.rs (target, request build) · pool.rs · tls.rs (group check) · stream.rs
  main.rs        CLI: keygen, sign, proxy, audit-check, policy validate|explain
tests/adversarial_harness/  threat-scoped live tests (real binary, real TLS mock upstream)
fuzz/          cargo-fuzz targets with property oracles (separate workspace; fuzz/README.md)
```

## Threat boundaries and non-goals

In scope: a prompt-injected or compromised MCP client, a network attacker on
the upstream link, a malicious upstream, and resource exhaustion through the
proxy. Out of scope:

- The listener is plain HTTP and does not authenticate clients. It binds
  loopback by default; `--allow-remote-listen` is required otherwise.
- Remote attestation. The TLS group check covers the proxy's own handshake.
- A compromised host or operator account. The policy and seed files are
  trusted; the seed is protected by file permissions only.
- Full-file audit rewrite, unless the terminal hash is anchored externally
  (`audit-check --expect-hash`).
- Independent review of `ml-dsa` and `aws-lc-rs`; neither has been audited for
  this project.

Details: [THREAT-MODEL](docs/THREAT-MODEL.md) ·
[ENVELOPE-V2](docs/ENVELOPE-V2.md) · [AUTHORIZATION](docs/AUTHORIZATION.md) ·
[IDENTITY-MODEL](docs/IDENTITY-MODEL.md) ·
[SECURITY-FINDINGS](docs/SECURITY-FINDINGS.md) (ledger).

## Configuration

Every key, its default and its bounds are in
[`policy.example.toml`](policy.example.toml); validation lives in
`src/policy/validate.rs`. Check a policy without starting the proxy:

```sh
q-sentinel policy validate --policy policy.toml
q-sentinel policy explain  --policy policy.toml --method tools/call
```

Running, signing, status codes, metrics and debugging: [`SKILL.md`](SKILL.md).

## Verification

CI (`.github/workflows/ci.yml`) runs these on every push and pull request:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets                          # unit + adversarial harness
cargo test --release --test adversarial_harness
cargo audit
```

The adversarial harness generates a private CA, runs a rustls mock upstream
(PQ or classical TLS; JSON, SSE, stall, flood and abort modes) and drives the
real `q-sentinel` binary over TCP. `audit_fail_closed::test_unwritable_audit_sink_fails_closed`
uses `/dev/full` and runs on Linux only.

Timing is measured, not quoted. Run it on your hardware:

```sh
cargo test --release --lib -- --exact crypto::sig::tests::verify_cost_is_measured_not_guessed --nocapture
cargo test --release --test adversarial_harness test_measures_proxy_overhead -- --nocapture
```
