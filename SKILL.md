---
name: q-sentinel
description: Deploy and operate q-sentinel, a fail-closed local proxy that enforces ML-DSA-65 envelope v2 signatures and post-quantum TLS for MCP JSON-RPC traffic. Use when configuring signed MCP requests, requiring X25519MLKEM768 upstream, debugging envelope/replay/stream rejections, or verifying and anchoring the audit hash chain.
---

# q-sentinel

A local HTTP enforcing proxy between an MCP client and one upstream MCP server.
It loads an immutable policy once, verifies a detached ML-DSA-65 signature over
a versioned envelope that binds the HTTP method, path, query, content type,
timestamp, nonce, and exact body bytes, and refuses anything that tries to
weaken enforcement. Verification is delegated to the RustCrypto `ml-dsa`
FIPS 204 implementation.

## Use this skill when

- Fronting a remote MCP server with signed, replay-protected JSON-RPC.
- Requiring TLS 1.3 with `X25519MLKEM768` on the upstream connection.
- Generating or rotating ML-DSA-65 envelope keys.
- Debugging `400`, `403`, `405`, `413`, `429`, `431`, `502`, or `503`
  responses from the proxy.
- Auditing blocked traffic with a hash chain and an external anchor.

## Build

Rust 1.85+.

```sh
git clone https://github.com/nirbhontop/q-sentinel.git
cd q-sentinel
cargo build --release
# target/release/q-sentinel
```

## CLI

```sh
q-sentinel keygen --out-dir ./keys

q-sentinel sign --privkey ./keys/agent.priv --file request.json \
  --method POST --path /mcp --query "" --content-type application/json

q-sentinel proxy --policy ./policy.toml --listen 127.0.0.1:8443 \
  --upstream https://mcp.example.com --audit-log ./audit.jsonl
# non-loopback listeners also require --allow-remote-listen

q-sentinel audit-check --log ./audit.jsonl [--expect-hash <terminal-sha3>]
```

`keygen` refuses to overwrite an existing pair, creates both files with
`create_new`, writes the private seed mode `0600` on Unix, fsyncs each file, and
reads the pair back to confirm the public key matches the seed before printing
success. The printed SHA3-256 fingerprint is the value used in
`allowed_key_sha3` and `revoked_key_sha3`.

`sign` prints five headers, including the required version:

```text
X-QSentinel-Version   2
X-QSentinel-Sig       hex ML-DSA-65 signature
X-QSentinel-PubKey    hex ML-DSA-65 verifying key
X-QSentinel-Timestamp Unix seconds, canonical decimal
X-QSentinel-Nonce     16 random bytes, 32 lowercase hex chars
```

Attach them verbatim. Any whitespace, header duplication, casing change on the
nonce, or serialization change invalidates verification. The signed fields are
the method, path, and query actually sent, so `--method`, `--path`, and
`--query` must match the request line; `--content-type` must match the
`content-type` header exactly.

## Envelope v2

```text
"q-sentinel-envelope-v2\n"
|| u32be(len(method))          || method            # uppercased ASCII
|| u32be(len(path))            || path              # leading '/', no '?' '#'
|| u32be(len(query))           || query             # no leading '?', no '#'
|| u32be(len(content-type))    || content-type      # exact header value
|| u32be(len(timestamp))       || timestamp         # canonical decimal string
|| u32be(len(nonce))           || nonce             # 32 lowercase hex chars
|| u32be(len(body digest))     || SHA3-256(body)
```

Every field is length-prefixed with a big-endian `u32`, so no field boundary is
ambiguous and no separator can be smuggled through a header value. v1
signatures have no version header and are rejected. The byte-level spec, field
limits, canonicalization rules, and migration notes are in
[`docs/ENVELOPE-V2.md`](docs/ENVELOPE-V2.md).

## Policy

```toml
schema_version = 1
allow_classical_fallback = false
require_ml_dsa = true
replay_window_secs = 300

revoked_key_sha3 = []
# allowed_key_sha3 = []          # empty = any non-revoked key

max_concurrent_requests = 64
max_concurrent_streams = 32
request_timeout_secs = 30
connect_timeout_secs = 10

# allowed_paths = ["/mcp"]       # default is /mcp only, exact match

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

Rules the proxy enforces:

- The policy is parsed with `deny_unknown_fields`, validated once, and never
  mutable. An unknown key is a startup error, not a silently ignored override.
- Revocation always wins over the allowlist. An empty allowlist accepts any
  non-revoked key.
- `replay_window_secs` caps timestamp drift and is bounded at 7 days.
- `allowed_paths` matches exactly and defaults to `/mcp`. A request for any
  other path is rejected before signature verification.
- `connect_timeout_secs` may not exceed `request_timeout_secs`, and
  `max_concurrent_streams` may not exceed `max_concurrent_requests`.
- `X-Allow-Classical`, `X-Skip-Verify`, and `X-QSentinel-Override-*` headers are
  rejected before verification or forwarding.

## Status codes

| Status | Meaning |
|---|---|
| `200` | Verified and forwarded |
| `400` | Ambiguous framing, bad `Content-Length`, or absolute-form request target |
| `403` | Missing/malformed envelope headers, wrong envelope version, stale timestamp, bad signature, revoked or disallowed key, duplicate nonce, unapproved path, or policy-override header |
| `405` | Method other than `POST` |
| `413` | Body exceeds `max_body_bytes` via `Content-Length` or streamed frames |
| `429` | `max_concurrent_requests` in flight |
| `431` | Request header block exceeds 64 KiB |
| `502` | Upstream connect/TLS/read failure, blocked TLS group downgrade, or ambiguous send |
| `503` | Replay-state failure (cache exhausted, WAL persistence, poisoned lock), stream capacity exhausted, or audit write failure with `audit_fail_closed = true` |

A failed send is **never retried**. Once the proxy cannot prove that no bytes
left the socket, the upstream may have executed the JSON-RPC call; retrying
could execute a side effect twice. The proxy answers `502` with detail
`send_ambiguous` and audits the ambiguity. Only a connection that is known to
have failed before any HTTP byte was written (for example, a TLS group
downgrade, checked before the handshake completes) is safely discarded.

## Streams

`text/event-stream` and chunked responses are relayed chunk by chunk under four
independent limits:

- `max_stream_bytes` total relayed bytes (`reason=byte_cap`),
- `stream_chunk_timeout_secs` maximum idle gap (`reason=chunk_timeout`),
- `max_stream_duration_secs` hard wall-clock lifetime (`reason=duration_cap`),
- `stream_chunk_timeout_secs` maximum wait for the downstream client to accept a
  chunk (`reason=client_send_timeout`).

Client disconnects are audited as `reason=client_cancelled`; upstream read
failures as `reason=read_error`. A global `max_concurrent_streams` semaphore
caps simultaneous relays (`503`, outcome `stream_capacity`). Streamed
connections are never returned to the pool: a partially consumed response
cannot be reused.

## Metrics

`GET /metrics` returns deterministic Prometheus text with fixed label sets and
zero-valued series present. It responds only to loopback peers unless
`allow_remote_health_metrics = true`.

```text
qsentinel_requests_total{outcome="ok"|"policy_override"|"sig_failure"|"replay"|"revoked"|"downgrade"|"upstream_error"|"body_too_large"|"method_not_allowed"|"replay_error"|"path_not_allowed"|"header_too_large"|"bad_framing"|"concurrency_limit"|"stream_capacity"}
qsentinel_downgrade_blocks_total{reason="negotiated_group"}
qsentinel_sig_failures_total{reason="missing_headers"|"malformed_headers"|"stale_timestamp"|"invalid_signature"|"revoked_key"|"key_not_allowed"|"unsupported_version"}
qsentinel_replay_blocks_total
qsentinel_replay_errors_total{reason="cache_exhausted"|"persistence"|"poisoned"}
qsentinel_stream_aborted_total{reason="byte_cap"|"chunk_timeout"|"duration_cap"|"client_send_timeout"|"client_cancelled"|"read_error"}
qsentinel_audit_failures_total
qsentinel_active_streams
qsentinel_upstream_pool_reused_total
```

`GET /healthz` reports the service version, policy digest, enforcement flags,
upstream URL, and pool key. Both endpoints are gated the same way.

## Audit log

Each line is `{seq, ts_unix, event, detail, prev_hash, hash}` with

```text
hash = SHA3-256(prev_hash_bytes || seq_le || ts_le || event || 0x1f || detail)
```

The log is held with an exclusive advisory lock for the process lifetime; a
second process fails to open it. Every line is flushed and `sync_data`-ed
before the request path continues. Editing, deleting, reordering, or inserting
a blank line breaks `audit-check`, and the proxy refuses to start on a broken
chain. Sequence overflow is a hard error.

Tamper evidence has a precise scope: the chain detects interior modification
relative to the file as it exists. An attacker who rewrites the entire file and
recomputes every hash from genesis produces a self-consistent log. To detect
that, record the terminal hash out of band and verify with
`q-sentinel audit-check --expect-hash`. An anchor held elsewhere cannot be
recomputed by an attacker who only controls the log file.

If an audit write fails, the rejection still counts and the failure is reported
on stderr and `qsentinel_audit_failures_total`. With `audit_fail_closed = true`
(default), the client receives `503` instead of the original rejection; with
`false`, the original response ships. Neither mode is silent.

## Debugging

- `stale_timestamp`: client clock drift exceeds `replay_window_secs`.
- `nonce_replay`: re-sign with a fresh nonce; do not reuse a signed envelope.
- `503` with `clock_unavailable`: the proxy host clock reads before 1970.
  Fix the host clock; counted under `stale_timestamp`.
- `400 request_framing_rejected` with `reason=incomplete_body`: the client
  sent fewer bytes than its `Content-Length`, or the connection broke mid-body.
  `reason=malformed_connection`: a `Connection` header that is not plain ASCII.
- `503 q_sentinel_audit_failure`: the audit log cannot be written (disk full,
  permissions, or an earlier append that could not be rolled back). Fix the
  disk and restart; the log refuses writes until then.
- `envelope_version_unsupported`: the client is still sending v1. Upgrade it;
  v1 is rejected outright, not downgraded.
- `envelope_headers_malformed` with an uppercase nonce: only lowercase hex is
  canonical on the wire.
- `503` with `cache_exhausted`: traffic exceeds `max_replay_entries` inside the
  replay window. Raise the cap or reduce concurrency; this is not a bad key.
- `403` on a request that worked before: check the key fingerprint against
  `revoked_key_sha3` and `allowed_key_sha3`.
- `502` with `negotiated_group`: the upstream fell back to a classical group.
  Check the server's TLS configuration or set `allow_classical_fallback`.
- `502` with `send_ambiguous`: the request may have executed upstream once.
  Check the tool's idempotency before re-issuing; q-sentinel will not retry it.
- Exact-body signature mismatch: sign the file that is actually sent, with no
  reserialization, and make sure method/path/query/content-type flags match the
  wire request.

## Limits

- The policy is trusted input; there is no hot reload.
- The incoming listener is plain HTTP. Loopback is the default; a non-loopback
  listen requires `--allow-remote-listen` and prints a warning. q-sentinel does
  not terminate TLS for clients and does not authenticate client identity.
  Put an authenticating TLS terminator in front if the listener is exposed.
- The TLS group check observes the proxy's own upstream handshake; it is not
  remote attestation.
- The proxy only protects traffic routed through it. A client that bypasses it
  and contacts the upstream directly is outside enforcement.
- The audit chain is tamper-evident, not tamper-proof, without an external
  anchor.
- HTTP/1.1 parsing and framing are owned by hyper; the proxy never forwards
  `Content-Length`, `Transfer-Encoding`, or `Connection`-nominated headers and
  always re-frames the exact buffered bytes it verified.
- RustCrypto `ml-dsa` has not received an independent public audit; evaluate an
  audited backend before production deployment.
