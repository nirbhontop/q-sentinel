---
name: q-sentinel
description: Deploy and operate q-sentinel, a fail-closed local proxy that enforces ML-DSA-65 request envelopes and post-quantum TLS for MCP JSON-RPC traffic. Use when configuring signed MCP requests, requiring X25519MLKEM768 upstream, debugging envelope or replay rejections, or verifying the audit hash chain.
---

# q-sentinel

A local HTTP enforcing proxy between an MCP client and one upstream MCP server.
It loads an immutable policy once, verifies a detached ML-DSA-65 signature on
every forwarded request, and refuses anything that tries to weaken enforcement.
Verification is delegated to the RustCrypto `ml-dsa` FIPS 204 implementation.

## Use this skill when

- Fronting a remote MCP server with signed, replay-protected JSON-RPC.
- Requiring TLS 1.3 with `X25519MLKEM768` on the upstream connection.
- Generating or rotating ML-DSA-65 envelope keys.
- Debugging `403`, `413`, `502`, or `503` responses from the proxy.
- Auditing blocked traffic with a tamper-evident hash chain.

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
q-sentinel sign --privkey ./keys/agent.priv --file request.json
q-sentinel proxy --policy ./policy.toml --listen 127.0.0.1:8443 \
  --upstream https://mcp.example.com --audit-log ./audit.jsonl
q-sentinel audit-check --log ./audit.jsonl
```

`keygen` refuses to overwrite an existing pair. On Unix the seed file is
written `0600`; on Windows the operator sets ACLs. The printed SHA3-256
fingerprint is the value used in `allowed_key_sha3` and `revoked_key_sha3`.

`sign` prints the four headers for the exact bytes of the file:

```text
X-QSentinel-Sig
X-QSentinel-PubKey
X-QSentinel-Timestamp
X-QSentinel-Nonce
```

Attach them verbatim. Any whitespace or serialization change invalidates the
signature because the body digest covers the exact request bytes.

## Signed message

```text
"q-sentinel-envelope-v1\n"
|| decimal(timestamp) || "\n"
|| lowercase-hex(nonce) || "\n"
|| SHA3-256(body)
```

The nonce is 16 random bytes, hex encoded. Header casing does not change the
canonical message: the proxy lowercases the nonce before verification.

## Policy

```toml
schema_version = 1
allow_classical_fallback = false
require_ml_dsa = true
replay_window_secs = 300

revoked_key_sha3 = []
# allowed_key_sha3 = []          # empty = any non-revoked key

max_replay_entries = 100000
# replay_state_path = "state/replay.jsonl"

max_body_bytes = 2097152
max_stream_bytes = 8388608
stream_chunk_timeout_secs = 15

max_idle_per_host = 8
idle_timeout_secs = 60

# upstream_ca_pem = "certs/private-ca.pem"
```

Rules the proxy enforces:

- Revocation always wins over the allowlist. An empty allowlist accepts any
  non-revoked key.
- `replay_window_secs` caps timestamp drift and is bounded at 7 days.
- The nonce cache is strict at `max_replay_entries`; expired records are swept
  lazily, and a full cache refuses new nonces rather than evicting evidence.
- When `replay_state_path` is set, accepted nonces survive restarts through a
  synced JSONL WAL; malformed or oversized state is a startup error.
- `upstream_ca_pem` adds a private CA bundle to the Mozilla roots.
- `X-Allow-Classical`, `X-Skip-Verify`, and `X-QSentinel-Override-*` headers are
  rejected before verification or forwarding.

## Status codes

| Status | Meaning |
|---|---|
| `200` | Verified and forwarded |
| `403` | Missing/malformed envelope, stale timestamp, bad signature, revoked or disallowed key, duplicate nonce |
| `413` | Body exceeds `max_body_bytes` via `Content-Length` or streamed frames |
| `405` | Method other than `POST` on a proxied path |
| `502` | Upstream transport, TLS group, or oversized buffered response failure |
| `503` | Replay-state failure: cache exhausted, WAL persistence error, poisoned lock |

A reused pooled upstream connection that fails before any response is retried
once on a fresh, group-checked connection. A fresh-connection failure is
terminal.

## Streams

`text/event-stream` and chunked responses are relayed chunk by chunk. The relay
aborts and appends `stream_aborted` to the audit log at `max_stream_bytes`
(`reason=byte_cap`) or after `stream_chunk_timeout_secs` with no frame
(`reason=chunk_timeout`). Streamed connections are never pooled.

## Metrics

`GET /metrics` returns deterministic Prometheus text:

```text
qsentinel_requests_total{outcome="ok"|"policy_override"|"sig_failure"|"replay"|"revoked"|"downgrade"|"upstream_error"|"body_too_large"|"method_not_allowed"|"replay_error"}
qsentinel_downgrade_blocks_total{reason="negotiated_group"}
qsentinel_sig_failures_total{reason="missing_headers"|"malformed_headers"|"stale_timestamp"|"invalid_signature"|"revoked_key"|"key_not_allowed"}
qsentinel_replay_blocks_total
qsentinel_replay_errors_total{reason="cache_exhausted"|"persistence"|"poisoned"}
qsentinel_upstream_pool_reused_total
```

`GET /healthz` prints the policy digest, enforcement flags, and pool key.

## Audit log

Each line is `{seq, ts_unix, event, detail, prev_hash, hash}` with

```text
hash = SHA3-256(prev_hash_bytes || seq_le || ts_le || event || 0x1f || detail)
```

Every line is flushed and `sync_data`-ed before the request path continues.
Editing, deleting, or reordering an entry breaks `audit-check`, and the proxy
refuses to start on a broken chain.

## Debugging

- `stale_timestamp`: client clock drift exceeds `replay_window_secs`.
- `nonce_replay`: re-sign with a fresh nonce; do not reuse a signed envelope.
- `503` with `cache_exhausted`: traffic exceeds `max_replay_entries` inside the
  replay window. Raise the cap or reduce concurrency; this is not a bad key.
- `403` on a request that worked before: check the key fingerprint against
  `revoked_key_sha3` and `allowed_key_sha3`.
- `502` with `negotiated_group`: the upstream fell back to a classical group.
  Check the server's TLS configuration or set `allow_classical_fallback`.
- Exact-body signature mismatch: sign the file that is actually sent, with no
  reserialization.

## Limits

- The policy is trusted input; there is no hot reload.
- The TLS group check observes the proxy's own upstream handshake; it is not
  remote attestation.
- The proxy only protects traffic routed through it. A client that bypasses it
  and contacts the upstream directly is outside enforcement.
- RustCrypto `ml-dsa` has not received an independent public audit; evaluate an
  audited backend before production deployment.
