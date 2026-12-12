# [q-sentinel](https://qsentinel-pi.vercel.app/)

`q-sentinel` is a local enforcing proxy and ML-DSA-65 envelope verifier for MCP
JSON-RPC traffic. It sits between an MCP client and an upstream MCP server,
loads a policy document once at startup, and drops any request that tries to
weaken that policy or that fails cryptographic verification.

## Threat model

An LLM does not craft TLS `ClientHello` packets, but a prompt injection or
poisoned tool description can coerce an agent orchestrator into switching the
upstream URL to a classical endpoint, stripping signature headers, or passing
downgrade flags. `q-sentinel` is the policy enforcement point for that traffic:

- Policy is loaded once from `policy.toml` into private, read-only fields.
  No header, JSON-RPC field, or upstream response can mutate it.
- `X-Allow-Classical`, `X-Skip-Verify`, and any `X-QSentinel-Override-*` header
  are rejected before verification or forwarding.
- With `require_ml_dsa = true`, every POST must carry a valid detached
  ML-DSA-65 signature over the exact request bytes, timestamp, and nonce.
- Revoked key fingerprints are rejected, and so are keys outside a configured
  allowlist. Revocation always wins over the allowlist.
- Replayed nonces are rejected inside `replay_window_secs`, and the nonce cache
  is hard-bounded by `max_replay_entries`. Expired records are swept lazily, and
  when `replay_state_path` is set the cache survives restarts through a synced
  JSONL WAL.
- With `allow_classical_fallback = false`, every new TLS connection to the
  upstream must negotiate `X25519MLKEM768` (TLS 1.3). Pooled connections are
  tagged with the group verified at handshake time and re-checked before reuse.
  A downgrade closes the connection before a single HTTP byte is sent.
- Request bodies larger than `max_body_bytes` are rejected from
  `Content-Length` before the payload is read, and the cap is enforced again on
  streamed frames when `Content-Length` is absent or understated.
- Streaming/SSE responses are relayed chunk by chunk under `max_stream_bytes`
  and `stream_chunk_timeout_secs`; aborts are audited with reason `byte_cap` or
  `chunk_timeout`.
- If a reused pooled upstream connection fails before any response arrives, the
  request is retried exactly once on a freshly handshaken connection.
- Every rejection is appended to a SHA3-256 hash-chained JSONL audit log, and
  each line is flushed and synced to storage before the request is answered.
- Counters are exposed on `GET /metrics` in Prometheus text format.

`q-sentinel` protects traffic that flows through it. It does not attest the
remote server beyond TLS, and it does not stop an agent that bypasses the proxy
and talks to the upstream directly. Deploy it as the only upstream the client
is configured to use.

## Architecture

```
src/
  policy.rs   strict TOML load, validation, allowlist/revocation, override detection
  crypto.rs   ML-DSA-65 keygen/sign/verify, envelope binding, bounded replay guard + WAL
  audit.rs    hash-chained JSONL writer and chain verifier
  proxy.rs    axum server, bounded upstream pool, TLS group enforcement,
              streaming relay, metrics, forwarding
  main.rs     keygen / proxy / sign / audit-check CLI
tests/
  adversarial_harness.rs   live TLS mock upstream + proxy socket tests
```

Signed message:

```
"q-sentinel-envelope-v1\n"
|| decimal(timestamp) || "\n"
|| lowercase-hex(nonce) || "\n"
|| SHA3-256(body)
```

Required headers:

```
X-QSentinel-Sig        hex ML-DSA-65 signature
X-QSentinel-PubKey     hex ML-DSA-65 verifying key
X-QSentinel-Timestamp  Unix seconds
X-QSentinel-Nonce      16 random bytes, hex
```

Policy (`policy.example.toml`):

```toml
schema_version = 1
allow_classical_fallback = false
require_ml_dsa = true
replay_window_secs = 300

revoked_key_sha3 = []
# allowed_key_sha3 = []            # empty = any non-revoked key

max_replay_entries = 100000
# replay_state_path = "state/replay.jsonl"

max_body_bytes = 2097152
max_stream_bytes = 8388608
stream_chunk_timeout_secs = 15

max_idle_per_host = 8
idle_timeout_secs = 60

# upstream_ca_pem = "certs/private-ca.pem"
```

`revoked_key_sha3` and `allowed_key_sha3` entries are the SHA3-256 fingerprints
printed by `keygen`. An empty allowlist accepts any key that is not revoked; a
non-empty allowlist accepts only listed keys, and a key present in both lists
is rejected as revoked. `upstream_ca_pem` optionally adds a private CA bundle
to the Mozilla roots. Relative paths are resolved against the proxy's working
directory.

## Build and test

Rust 1.85+.

```sh
cargo build --release
cargo test
cargo test --release
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

`cargo test` runs 35 unit tests and 21 integration tests. The integration suite
generates a private CA, starts a real rustls TLS mock upstream (JSON, delayed
SSE, stalled SSE, unbounded flood, and abort-on-reuse modes), runs the real
`q-sentinel` binary on an ephemeral port, and drives it over TCP. It covers:

- `test_valid_pqc_and_ml_dsa_passes`
- `test_blocks_classical_tls_downgrade`
- `test_blocks_prompt_injected_header_override`
- `test_blocks_tampered_jsonrpc_payload`
- `test_blocks_replay_attack`
- `test_blocks_revoked_key`
- `test_sign_command_emits_verifiable_headers`
- `test_pool_reuses_verified_connections`
- `test_pool_evicts_connection_after_idle_timeout`
- `test_stale_pooled_connection_is_retried_once`
- `test_streaming_sse_relay_preserves_chunks_and_type`
- `test_stream_byte_cap_truncates_and_audits`
- `test_stream_idle_timeout_aborts_and_audits`
- `test_replay_state_survives_restart`
- `test_key_allowlist_and_revocation_precedence`
- `test_nonce_case_canonicalization_and_cache_exhaustion`
- `test_metrics_endpoint_counts_outcomes`
- `test_rejects_oversized_request_before_reading`
- `test_chunked_oversized_body_rejected_413`
- `test_tampered_audit_log_blocks_proxy_startup`
- `test_measures_proxy_overhead`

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

Sign a request body and send it:

```sh
q-sentinel sign --privkey ./keys/agent.priv --file request.json

# The command prints the four X-QSentinel-* headers. Attach them verbatim:
curl -s http://127.0.0.1:8443/mcp \
  -H "content-type: application/json" \
  -H "X-QSentinel-Sig: ..." \
  -H "X-QSentinel-PubKey: ..." \
  -H "X-QSentinel-Timestamp: ..." \
  -H "X-QSentinel-Nonce: ..." \
  --data-binary @request.json
```

Point a Streamable HTTP MCP client at `http://127.0.0.1:8443/mcp` and have it
attach those headers to each request. `q-sentinel` is an HTTP proxy, not a
stdio-to-HTTP bridge.

Local endpoints: `GET /healthz` prints the policy digest, enforcement flags, and
pool key; `GET /metrics` prints Prometheus counters. Only `POST` is proxied; any
other method on a proxied path returns 405.

## Metrics

`GET /metrics` is deterministic: fixed label sets and fixed series order, with
zero-valued series always present.

```
qsentinel_requests_total{outcome="ok"|"policy_override"|"sig_failure"|"replay"|"revoked"|"downgrade"|"upstream_error"|"body_too_large"|"method_not_allowed"|"replay_error"}
qsentinel_downgrade_blocks_total{reason="negotiated_group"}
qsentinel_sig_failures_total{reason="missing_headers"|"malformed_headers"|"stale_timestamp"|"invalid_signature"|"revoked_key"|"key_not_allowed"}
qsentinel_replay_blocks_total
qsentinel_replay_errors_total{reason="cache_exhausted"|"persistence"|"poisoned"}
qsentinel_upstream_pool_reused_total
```

Replay-state failures (cache saturation, WAL persistence errors, a poisoned
lock) answer `503 Service Unavailable` with outcome `replay_error`; they are
counted separately from signature failures.

## Streaming

Responses with `Content-Type: text/event-stream` or chunked transfer encoding
are relayed as the upstream produces them. The relay stops at
`max_stream_bytes` total bytes (`reason=byte_cap`) or when no chunk arrives for
`stream_chunk_timeout_secs` (`reason=chunk_timeout`); both aborts emit a
`stream_aborted` audit entry. A streamed connection is never returned to the
pool, because a partially consumed response cannot be reused safely.
Non-streaming responses are buffered up to `max_body_bytes` as before.

If a pooled upstream connection dies between the readiness check and the write,
the proxy discards it and retries the request once on a freshly established,
group-checked connection. A failure on that fresh connection is terminal, so a
dead upstream is never retried in a loop.

## Audit log

```sh
q-sentinel audit-check --log ./audit.jsonl
```

Each line is `{seq, ts_unix, event, detail, prev_hash, hash}` where

```
hash = SHA3-256(prev_hash_bytes || seq_le || ts_le || event || 0x1f || detail)
```

Editing, deleting, or reordering an entry breaks verification. The proxy
refuses to start if it is pointed at a broken chain. Every appended line is
flushed and `sync_data`-ed before the request path continues, so a blocked
request survives an immediate process kill or power loss.

## Measured latency

Measured on this machine, not illustrative:

- CPU: Intel Core i7-13650HX
- OS: Windows 11, rustc 1.100.1
- Build: `--release`

| Measurement | Result |
| --- | --- |
| Proxy round trip, first request through a cold proxy process (includes process warm-up and X25519MLKEM768 handshake) | 108–129 ms across five runs |
| Proxy round trip, fresh TLS handshake on a warm proxy process | 3.7–20.3 ms across five runs |
| Proxy round trip, pooled connection (`test_measures_proxy_overhead`, 100 sequential signed requests) | median 1.4–2.0 ms across five runs; p95 1.8–23.5 ms |
| ML-DSA-65 verification (`crypto::tests::verify_cost_is_measured_not_guessed`, 200 ops) | 233.2–282.2 µs/op across runs |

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
p95 values vary run to run because host scheduling outliers land in the tail;
medians were stable across runs. Numbers will vary by CPU and loopback stack.

## Security assumptions and limits

- The policy file is trusted input. Its directory permissions are the
  operator's responsibility; a tampered policy is still loaded at startup.
  There is no hot reload.
- `keygen` writes the 32-byte seed as hex. Unix permissions are set to `0600`;
  on Windows, file ACLs must be set by the operator.
- The replay cache is bounded at `max_replay_entries`. Expired records are swept
  when the map fills and every 256 accepted nonces, so the hot path stays O(1)
  amortized; when full of live records it refuses new nonces rather than
  evicting replay evidence. Without `replay_state_path` it resets on restart and
  timestamp freshness still limits nonce reuse to the replay window; with it,
  expired records are pruned on load, malformed or oversized state is a startup
  error, and compaction writes a PID-unique temporary file before an atomic
  rename.
- The TLS group check observes the proxy's own upstream handshake. It is not
  remote attestation. Reused pooled connections keep the group recorded at
  their handshake and are checked against policy before every reuse.
- Request bodies and buffered non-streaming responses are capped at
  `max_body_bytes` (default 2 MiB), including chunked request bodies without a
  usable `Content-Length`. Streamed responses are capped at `max_stream_bytes`
  (default 8 MiB) and `stream_chunk_timeout_secs` (default 15). Streamed
  responses are relayed byte for byte and are not buffered for inspection.
- A pooled upstream connection is retried once on a fresh connection only when
  the failure happens before any response bytes arrive. Fresh-connection
  failures return `502` and are not retried.
- Upstream HTTP/1.1 keep-alive only; the proxy does not attempt HTTP/2 or
  HTTP/3 to the upstream.
- The `ml-dsa` crate is the RustCrypto FIPS 204 implementation and has not
  received an independent public audit; evaluate an audited backend before
  production deployment.

## License

MIT.
