# [q-sentinel](https://q-sentinel-mcp.vercel.app/)

`q-sentinel` is a local enforcing proxy and ML-DSA-65 envelope verifier for MCP
JSON-RPC traffic. It sits between an MCP client and an upstream MCP server,
loads a policy document once at startup, and drops any request that tries to
weaken that policy or that fails cryptographic verification.

Version 0.4.0 adds **deployment modes** and **MCP method authorization**:
`deployment_mode = "secure"` makes an empty key allowlist a startup error
instead of silently accepting every key; the new `allowed_methods` field gates
which JSON-RPC method values are forwarded; and `q-sentinel policy validate`
and `policy explain` give operators a way to audit the loaded policy from the
command line. For the full change log see
[`docs/archive/IMPLEMENTATION-LOG.md`](docs/archive/IMPLEMENTATION-LOG.md) (archived, non-normative).

Version 0.3.0 introduced **envelope v2**: the signature now binds the HTTP
method, path, query string, and content type in addition to the timestamp,
nonce, and exact body bytes. v1 signatures are rejected outright. The change
was breaking by design; see [`docs/ENVELOPE-V2.md`](docs/ENVELOPE-V2.md).

## Threat model

An LLM does not craft TLS `ClientHello` packets, but a prompt injection or
poisoned tool description can coerce an agent orchestrator into switching the
upstream URL to a classical endpoint, stripping signature headers, rewriting a
path, or passing downgrade flags. `q-sentinel` is the policy enforcement point
for that traffic:

- Policy is loaded once from `policy.toml` into private, read-only fields.
  Unknown keys are rejected. No header, JSON-RPC field, or upstream response can
  mutate a loaded policy.
- `X-Allow-Classical`, `X-Skip-Verify`, and any `X-QSentinel-Override-*` header
  are rejected before verification or forwarding.
- With `require_ml_dsa = true`, every POST must carry a valid detached
  ML-DSA-65 signature over the canonical envelope v2: method, path, query,
  content type, timestamp, nonce, and the SHA3-256 digest of the exact request
  bytes. Moving a signed request to another method, path, query, or content type
  invalidates it.
- Only paths in `allowed_paths` are forwarded; the default is `/mcp` exactly.
- Revoked key fingerprints are rejected, and so are keys outside a configured
  allowlist. Revocation always wins over the allowlist. With
  `deployment_mode = "secure"`, an empty allowlist is a startup error; with
  the default `"development"` mode it accepts any non-revoked key.
- After a valid signature, the JSON-RPC `method` field is checked against
  `allowed_methods`. The default covers all standard MCP methods; an empty
  list rejects every request.
- Replayed nonces are rejected inside `replay_window_secs`, and the nonce cache
  is hard-bounded by `max_replay_entries`. Expired records are swept lazily.
  With `replay_state_path`, the cache survives restarts through a synced JSONL
  WAL: a nonce is persisted and fsynced **before** it is accepted, an incomplete
  trailing record is truncated and never acknowledged, and malformed or
  oversized state fails startup closed. The state file is exclusively locked for
  the process lifetime.
- With `allow_classical_fallback = false`, every new TLS connection to the
  upstream must negotiate `X25519MLKEM768` (TLS 1.3). Pooled connections are
  tagged with the group verified at handshake time and re-checked before reuse.
  A downgrade closes the connection before a single HTTP byte is sent.
- Request bodies larger than `max_body_bytes` are rejected from
  `Content-Length` before the payload is read, and the cap is enforced again on
  streamed frames when `Content-Length` is absent or understated.
- Request headers larger than 64 KiB, duplicate/conflicting framing headers, and
  absolute-form request targets are rejected before verification.
- Streaming/SSE responses are relayed chunk by chunk under a byte ceiling, an
  idle-gap timeout, a hard lifetime ceiling, a downstream send timeout, and a
  global stream-concurrency limit; every abort is audited with a reason.
- A failed upstream send is **never retried**. If the proxy cannot prove that no
  bytes left the socket, the request may have executed; it answers `502` with
  detail `send_ambiguous` and audits the ambiguity.
- Every rejection is appended to a SHA3-256 hash-chained JSONL audit log, and
  each line is flushed and synced before the request is answered. The log is
  exclusively locked, blank lines are corruption, and an external anchor
  (`audit-check --expect-hash`) detects a fully recomputed rewrite. If an audit
  write fails, the failure is reported and, by default, the request is answered
  `503` (`audit_fail_closed = true`).
- Counters are exposed on `GET /metrics` in Prometheus text format, gated to
  loopback peers unless `allow_remote_health_metrics = true`.

`q-sentinel` protects traffic that flows through it. It does not attest the
remote server beyond TLS, and it does not stop an agent that bypasses the proxy
and talks to the upstream directly. Deploy it as the only upstream the client
is configured to use. The findings from the 0.3.0 hardening pass, including
what is fixed, partially mitigated, or left to external review, are in
[`docs/SECURITY-FINDINGS.md`](docs/SECURITY-FINDINGS.md).

## Architecture

```
src/
  policy/     strict TOML load (mod.rs), validation (validate.rs),
              allowlist/revocation/method/path evaluation and override
              detection (eval.rs), error types (error.rs)
  crypto/     ML-DSA-65 keygen/sign/verify (sig.rs), envelope v2 (envelope.rs),
              fingerprints (keys.rs), bounded replay guard (replay/mod.rs)
              and its locked WAL file I/O (replay/wal.rs)
  audit.rs    locked hash-chained JSONL writer, anchored chain verifier
  proxy/      axum server and handler (mod.rs), envelope + method checks
              (enforce.rs), framing and hop-by-hop rules (framing.rs),
              metrics/state (state.rs), request handler (handler.rs);
              upstream/: target parsing (mod.rs), pool (pool.rs), TLS group
              enforcement (tls.rs), streaming limits (stream.rs)
  main.rs     keygen / proxy / sign / audit-check / policy CLI
tests/
  adversarial_harness.rs   entry point; threat-scoped modules live in
                           tests/adversarial_harness/
docs/
  ENVELOPE-V2.md           byte-level signed message specification
  IDENTITY-MODEL.md        key identity model, lifecycle, limitations
  AUTHORIZATION.md         authorization layers, method gating, denial semantics
  SECURITY-FINDINGS.md     0.3.x review findings and remaining risk
  THREAT-MODEL.md          assets, attackers, trust boundaries
  archive/                 superseded plans and logs; non-normative
```

Envelope v2:

```
"q-sentinel-envelope-v2\n"
|| u32be(len) || method            # uppercased ASCII
|| u32be(len) || path              # leading '/', no '?' or '#'
|| u32be(len) || query             # exact, without the leading '?'
|| u32be(len) || content-type      # exact single header value
|| u32be(len) || timestamp         # canonical decimal seconds
|| u32be(len) || nonce             # 32 lowercase hex characters
|| u32be(len) || SHA3-256(body)    # 32 raw digest bytes
```

Required headers:

```
X-QSentinel-Version   2
X-QSentinel-Sig       hex ML-DSA-65 signature (3309 bytes)
X-QSentinel-PubKey    hex ML-DSA-65 verifying key (1952 bytes)
X-QSentinel-Timestamp Unix seconds, canonical decimal
X-QSentinel-Nonce     16 random bytes, 32 lowercase hex characters
```

Every header must appear exactly once. Duplicate values, uppercase nonce hex,
noncanonical timestamps, oversized hex blobs, and any version other than `2` are
rejected before verification. Because the fields are length-prefixed rather
than separator-delimited, no value can shift a field boundary.

Policy (`policy.example.toml`):

```toml
schema_version = 1
allow_classical_fallback = false
require_ml_dsa = true
replay_window_secs = 300
deployment_mode = "development"    # "secure" requires a non-empty allowed_key_sha3

revoked_key_sha3 = []
# allowed_key_sha3 = []            # empty = any non-revoked key (development mode)
# allowed_methods = [              # default: all standard MCP methods
#   "initialize", "tools/list", "tools/call", "ping",
# ]

max_concurrent_requests = 64
max_concurrent_streams = 32
request_timeout_secs = 30
connect_timeout_secs = 10

# allowed_paths = ["/mcp"]         # default is /mcp only, exact match

max_replay_entries = 100000
# replay_state_path = "state/replay.jsonl"

max_body_bytes = 2097152
max_stream_bytes = 8388608
stream_chunk_timeout_secs = 15
max_stream_duration_secs = 300

max_idle_per_host = 8
idle_timeout_secs = 60

audit_fail_closed = true
# allow_remote_health_metrics = false

# upstream_ca_pem = "certs/private-ca.pem"
```

`revoked_key_sha3` and `allowed_key_sha3` entries are the SHA3-256 fingerprints
printed by `keygen`. An empty allowlist accepts any key that is not revoked; a
non-empty allowlist accepts only listed keys, and a key present in both lists
is rejected as revoked. `upstream_ca_pem` optionally adds a private CA bundle
to the Mozilla roots. Relative paths are resolved against the proxy's working
directory. `connect_timeout_secs` must not exceed `request_timeout_secs`, and
`max_concurrent_streams` must not exceed `max_concurrent_requests`.

## Build and test

Rust 1.85+.

```sh
cargo build --release
cargo test --all-features
cargo test --release
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
```

`cargo test --release` runs **73 unit tests and 44 adversarial integration tests**.
The integration suite generates a private CA, starts a real rustls TLS mock
upstream (JSON, slow-JSON, duplicate-cookie, delayed SSE, stalled SSE,
unbounded flood, and abort-on-reuse modes), runs the real `q-sentinel` binary on
an ephemeral port, and drives it over TCP. Nothing is mocked inside the
enforcement path. Tests are split by threat scope into sub-modules under
`tests/adversarial_harness/`.

The 44 adversarial tests (grouped by module):

**transport** — connection pooling, streaming, rate-limiting, metrics
- `test_valid_pqc_and_ml_dsa_passes`
- `test_pool_reuses_verified_connections`
- `test_pool_evicts_connection_after_idle_timeout`
- `test_ambiguous_send_is_not_retried`
- `test_streaming_sse_relay_preserves_chunks_and_type`
- `test_stream_byte_cap_truncates_and_audits`
- `test_stream_idle_timeout_aborts_and_audits`
- `test_stream_lifetime_cap_aborts_and_audits`
- `test_global_stream_limit_rejects_excess_stream`
- `test_client_cancellation_is_audited`
- `test_duplicate_set_cookie_headers_are_preserved`
- `test_measures_proxy_overhead`
- `test_metrics_endpoint_counts_outcomes`
- `test_chunked_oversized_body_rejected_413`
- `test_concurrency_limit_returns_429`

**downgrade** — TLS group enforcement
- `test_blocks_classical_tls_downgrade`
- `test_mismatched_upstream_ca_fails_handshake`

**forged_identity** — envelope and signature attacks
- `test_blocks_prompt_injected_header_override`
- `test_blocks_tampered_jsonrpc_payload`
- `test_blocks_method_substitution`
- `test_blocks_path_query_and_content_type_substitution`
- `test_blocks_wrong_envelope_version`
- `test_blocks_validly_signed_stale_timestamp`
- `test_sign_command_emits_verifiable_headers`
- `test_blocks_truncated_signature_header`
- `test_blocks_pubkey_header_with_trailing_garbage`
- `test_blocks_duplicate_envelope_header`

**replay** — nonce WAL and replay guard
- `test_blocks_replay_attack`
- `test_concurrent_duplicate_nonces_accept_exactly_one`
- `test_replay_state_survives_restart`
- `test_nonce_case_and_cache_exhaustion`

**framing_bounds** — oversized / malformed framing
- `test_ambiguous_framing_never_reaches_upstream`
- `test_oversized_header_block_rejected`
- `test_rejects_oversized_request_before_reading`
- `test_remote_listen_requires_explicit_flag`

**policy_bypass** — policy enforcement and revocation
- `test_blocks_unapproved_path_before_verification`
- `test_explicit_path_allowlist_permits_listed_endpoint`
- `test_blocks_revoked_key`
- `test_key_allowlist_and_revocation_precedence`
- `test_blocks_jsonrpc_method_denied`
- `test_secure_mode_empty_allowlist_refuses_startup`

**audit_fail_closed** — hash-chained audit log integrity
- `test_tampered_audit_log_blocks_proxy_startup`
- `test_blank_audit_line_is_rejected`
- `test_audit_check_requires_matching_anchor`

## Usage

```sh
# 1. Generate an ML-DSA-65 keypair.
q-sentinel keygen --out-dir ./keys

# 2. Copy and review the policy.
cp policy.example.toml policy.toml

# 3. Start the proxy in front of a remote MCP server.
q-sentinel proxy \
  --policy ./policy.toml \
  --listen 127.0.0.1:8443 \
  --upstream https://mcp.example.com \
  --audit-log ./audit.jsonl
```

The listener is plain HTTP and defaults to loopback. A non-loopback `--listen`
is refused unless `--allow-remote-listen` is passed, and the proxy prints a
warning: client-to-proxy traffic is not encrypted and q-sentinel does not
authenticate client identity. Terminate TLS and authenticate clients in front
of it if it is exposed beyond the host.

Validate a policy and explain its decisions:

```sh
# Validate a policy file (useful in CI)
q-sentinel policy validate --policy policy.toml

# Explain the effective settings; optionally check a key or method
q-sentinel policy explain --policy policy.toml --method tools/call
q-sentinel policy explain --policy policy.toml --fingerprint aabb...64chars
```

Sign a request body and send it:

```sh
q-sentinel sign --privkey ./keys/agent.priv --file request.json \
  --method POST --path /mcp --query "" --content-type application/json

# The command prints the five X-QSentinel-* headers. Attach them verbatim:
curl -s http://127.0.0.1:8443/mcp \
  -H "content-type: application/json" \
  -H "X-QSentinel-Version: 2" \
  -H "X-QSentinel-Sig: ..." \
  -H "X-QSentinel-PubKey: ..." \
  -H "X-QSentinel-Timestamp: ..." \
  -H "X-QSentinel-Nonce: ..." \
  --data-binary @request.json
```

Point a Streamable HTTP MCP client at `http://127.0.0.1:8443/mcp` and have it
attach those headers to each request. `q-sentinel` is an HTTP proxy, not a
stdio-to-HTTP bridge.

Local endpoints: `GET /healthz` prints the service version, policy digest,
enforcement flags, upstream URL, and pool key; `GET /metrics` prints Prometheus
counters. Both answer only loopback peers unless
`allow_remote_health_metrics = true`; other peers get `404`. Only `POST` is
proxied; any other method returns `405`.

## Status codes

| Status | Meaning |
|---|---|
| `200` | Verified and forwarded |
| `400` | Ambiguous framing, bad `Content-Length`, or absolute-form target |
| `403` | Envelope, version, timestamp, signature, key, replay, path, override, or method rejection |
| `405` | Method other than `POST` |
| `413` | Body exceeds `max_body_bytes` |
| `429` | `max_concurrent_requests` in flight |
| `431` | Request header block exceeds 64 KiB |
| `502` | Upstream failure, blocked downgrade, or ambiguous send |
| `503` | Replay-state failure, stream capacity exhausted, or audit failure under fail-closed |

## Metrics

`GET /metrics` is deterministic: fixed label sets and fixed series order, with
zero-valued series always present.

```
qsentinel_requests_total{outcome="ok"|"policy_override"|"sig_failure"|"replay"|"revoked"|"downgrade"|"upstream_error"|"body_too_large"|"method_not_allowed"|"replay_error"|"path_not_allowed"|"header_too_large"|"bad_framing"|"concurrency_limit"|"stream_capacity"|"jsonrpc_method_denied"}
qsentinel_downgrade_blocks_total{reason="negotiated_group"}
qsentinel_sig_failures_total{reason="missing_headers"|"malformed_headers"|"stale_timestamp"|"invalid_signature"|"revoked_key"|"key_not_allowed"|"unsupported_version"}
qsentinel_replay_blocks_total
qsentinel_replay_errors_total{reason="cache_exhausted"|"persistence"|"poisoned"}
qsentinel_stream_aborted_total{reason="byte_cap"|"chunk_timeout"|"duration_cap"|"client_send_timeout"|"client_cancelled"|"read_error"}
qsentinel_audit_failures_total
qsentinel_active_streams
qsentinel_upstream_pool_reused_total
```

Replay-state failures (cache saturation, WAL persistence errors, a poisoned
lock) answer `503` with outcome `replay_error`; they are counted separately from
signature failures. Metrics never carry nonces, keys, signatures, bodies, or
policy paths — only fixed labels and counters.

## Streaming

Responses with `Content-Type: text/event-stream` or chunked transfer encoding
are relayed as the upstream produces them. The relay stops on any of:

- `max_stream_bytes` total bytes (`reason=byte_cap`),
- no chunk for `stream_chunk_timeout_secs` (`reason=chunk_timeout`),
- `max_stream_duration_secs` wall-clock lifetime (`reason=duration_cap`),
- a downstream client that will not accept a chunk for
  `stream_chunk_timeout_secs` (`reason=client_send_timeout`),
- client disconnect (`reason=client_cancelled`),
- upstream read failure (`reason=read_error`).

Every abort emits a `stream_aborted` audit entry and a labeled counter. A global
`max_concurrent_streams` semaphore caps simultaneous relays; a response that
would exceed it is dropped and answered `503` with outcome `stream_capacity`
before any frame is relayed. A streamed connection is never returned to the
pool, because a partially consumed response cannot be reused safely.
Non-streaming responses are buffered up to `max_body_bytes`.

## Audit log

```sh
q-sentinel audit-check --log ./audit.jsonl
q-sentinel audit-check --log ./audit.jsonl --expect-hash <terminal-sha3>
```

Each line is `{seq, ts_unix, event, detail, prev_hash, hash}` where

```
hash = SHA3-256(prev_hash_bytes || seq_le || ts_le || event || 0x1f || detail)
```

Editing, deleting, reordering, or inserting a blank line breaks verification.
The proxy holds an exclusive advisory lock on the log for its lifetime; a second
proxy process fails to start rather than interleaving sequence numbers. It also
refuses to start if it is pointed at a broken chain. Every appended line is
flushed and `sync_data`-ed before the request path continues, so a blocked
request survives an immediate process kill or power loss. Sequence-number
overflow is a hard error, never a wrap.

The chain is tamper-evident, not tamper-proof: an attacker who rewrites the
whole file and recomputes every hash from genesis produces a self-consistent
log. Hold the terminal hash outside the file (CI artifact, signed release note,
another host) and pass it with `--expect-hash` to detect that. An attacker who
only controls the log cannot forge the anchor.

If a write fails, the failure is printed to stderr and counted in
`qsentinel_audit_failures_total`. With `audit_fail_closed = true` (default) the
client receives `503`; with `false` the original rejection ships. Neither mode
fails silently.

## Measured latency

Measured on this machine, not illustrative:

- CPU: Intel Core i7-13650HX
- OS: Windows 11, rustc 1.100.1
- Build: `--release`

| Measurement | Result |
| --- | --- |
| Proxy round trip, first request through a cold proxy process (includes process warm-up and X25519MLKEM768 handshake) | 107.3 ms |
| Proxy round trip, fresh TLS handshake on a warm proxy process | 6.5 ms |
| Proxy round trip, pooled connection (`test_measures_proxy_overhead`, 100 sequential signed requests) | median 1.48 ms; p95 3.25 ms; max 22.7 ms |
| ML-DSA-65 verification (`crypto::tests::verify_cost_is_measured_not_guessed`, 200 ops) | 234.9 µs/op |

Reproduce:

```sh
cargo test --release --test adversarial_harness test_measures_proxy_overhead -- --nocapture
cargo test --release --lib crypto::tests::verify_cost_is_measured_not_guessed -- --nocapture
```

The pooled measurement reuses one verified upstream connection across the
100-request loop; client-side request signing happens outside the timed section.
The fresh-handshake measurement waits for `idle_timeout_secs` to expire, then
pays a new TLS handshake on an already warm process. The cold-process number
adds one-time process page-in and crypto initialization on top of the handshake.
Numbers will vary by CPU and loopback stack. Envelope v2 adds no measurable
verification cost: it hashes the same body and signs seven short header fields
instead of two.

## Security assumptions and limits

- The policy file is trusted input. Its directory permissions are the
  operator's responsibility; a tampered policy is still loaded at startup.
  There is no hot reload.
- `keygen` writes the 32-byte seed as hex, created exclusively, fsynced, and
  read back for consistency. Unix permissions are `0600`; on Windows, file ACLs
  must be set by the operator. The seed is zeroized in memory where practical.
- The replay cache is bounded at `max_replay_entries`. Expired records are swept
  when the map fills and every 256 accepted nonces; when full of live records it
  refuses new nonces rather than evicting replay evidence. Without
  `replay_state_path` it resets on restart and timestamp freshness still limits
  nonce reuse to the replay window; with it, a nonce is durable before it is
  accepted, malformed or oversized state is a startup error, and compaction
  writes a `create_new` temporary file before an atomic rename.
- The incoming listener is plain HTTP and unauthenticated. Loopback is the
  default; remote exposure is an explicit opt-in with a warning.
- The TLS group check observes the proxy's own upstream handshake. It is not
  remote attestation. Reused pooled connections keep the group recorded at
  their handshake and are checked against policy before every reuse.
- Request bodies and buffered non-streaming responses are capped at
  `max_body_bytes` (default 2 MiB), including chunked request bodies without a
  usable `Content-Length`. Streamed responses are capped at `max_stream_bytes`
  (default 8 MiB) plus the idle, lifetime, and send timeouts above. Streamed
  responses are relayed byte for byte and are not buffered for inspection.
- Upstream HTTP/1.1 keep-alive only; the proxy does not attempt HTTP/2 or
  HTTP/3 to the upstream. Client-side HTTP/1.1 parsing and framing are owned by
  hyper; the proxy never forwards framing headers and re-frames the exact
  buffered bytes it verified.
- The `ml-dsa` crate is the RustCrypto FIPS 204 implementation and has not
  received an independent public audit; evaluate an audited backend before
  production deployment.

## Documentation

- [`docs/ENVELOPE-V2.md`](docs/ENVELOPE-V2.md) — byte-level signed message,
  canonicalization, rejection rules, migration.
- [`docs/IDENTITY-MODEL.md`](docs/IDENTITY-MODEL.md) — key identity model,
  lifecycle, limitations, planned improvements.
- [`docs/AUTHORIZATION.md`](docs/AUTHORIZATION.md) — authorization layers,
  method gating, denial semantics, what is not enforced.
- [`docs/archive/IMPLEMENTATION-LOG.md`](docs/archive/IMPLEMENTATION-LOG.md) (archived, non-normative) — change log
  with test results, invariant verification, and open issues.
- [`docs/SECURITY-FINDINGS.md`](docs/SECURITY-FINDINGS.md) — 0.3.x findings,
  fixed/partial/external classification, remaining risk.
- [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) — assets, adversaries, trust
  boundaries, out-of-scope.

## License

MIT.
