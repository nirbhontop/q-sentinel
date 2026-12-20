---
name: q-sentinel
description: Deploy and operate q-sentinel, a fail-closed local proxy that enforces ML-DSA-65 envelope v2 signatures and post-quantum TLS for MCP JSON-RPC traffic. Use when configuring signed MCP requests, requiring X25519MLKEM768 upstream, debugging envelope/replay/stream rejections, or verifying and anchoring the audit hash chain.
---

# q-sentinel operator contract

What the proxy guarantees, and which code and tests back each guarantee, is in
`README.md`. The signed bytes are specified in `docs/ENVELOPE-V2.md`, and
every policy key is in `policy.example.toml`. This file covers running the
proxy and reading its answers.

## Use this skill when

- Fronting a remote MCP server with signed, replay-protected JSON-RPC.
- Requiring TLS 1.3 with `X25519MLKEM768` on the upstream connection.
- Generating, allowlisting or revoking ML-DSA-65 keys.
- Explaining a `400`–`503` from the proxy.
- Verifying or anchoring the audit hash chain.

## Commands

```sh
cargo build --release                                   # Rust 1.85+
q-sentinel keygen --out-dir ./keys                      # agent.priv, agent.pub, prints fingerprint
q-sentinel policy validate --policy policy.toml         # non-zero exit on any error
q-sentinel policy explain  --policy policy.toml [--fingerprint F] [--method M] [--tool T]
q-sentinel proxy --policy policy.toml --listen 127.0.0.1:8443 \
  --upstream https://mcp.example.com --audit-log audit.jsonl [--allow-remote-listen]
q-sentinel sign --privkey keys/agent.priv --file request.json \
  --method POST --path /mcp --query "" --content-type application/json
q-sentinel audit-check --log audit.jsonl [--expect-hash <terminal-sha3>]
```

- `keygen` refuses to overwrite and writes the seed `0600` on Unix. On
  Windows, set the file ACL yourself. Put the printed fingerprint in an
  `[[identity]]` table (`key_sha3`) with the tools it may call; to rotate, add
  a new identity for the new key and move the old fingerprint to
  `revoked_key_sha3`.
- Secure mode is the default when `deployment_mode` is omitted. The proxy
  exits at startup, with a message naming the field, unless
  `require_ml_dsa = true`, at least one key is trusted, `replay_state_path` is
  set, `allow_classical_fallback = false` and `audit_fail_closed = true`. On
  Unix it also exits if the policy file is writable by group or others
  (`chmod go-w policy.toml`). Write `deployment_mode = "development"` only for
  local testing.
- `sign` prints five headers. Send them unchanged, with exactly the method,
  path, query, `content-type` and body bytes you signed. Any re-serialization
  breaks the signature.
- The policy is read once at startup. Restart to apply changes.
- `/healthz` and `/metrics` answer loopback peers only, unless
  `allow_remote_health_metrics = true`.

## Status codes

Every non-200 is a JSON body `{"error","event","detail"}` and an audit entry.

| Status | `event` (detail) | Action |
|---|---|---|
| 400 | `request_framing_rejected` (`absolute_form_target`, `duplicate_content_length`, `content_length_and_transfer_encoding`, `malformed_connection`, `incomplete_body`, …) | Fix the client's HTTP framing |
| 403 | `policy_override_attempt` | Remove override headers; policy cannot be changed per request |
| 403 | `path_not_allowed` | Use a path in `allowed_paths` (default `/mcp`) |
| 403 | `envelope_headers_missing` / `envelope_headers_malformed` / `envelope_version_unsupported` | Send all five headers once; lowercase nonce hex; version `2` |
| 403 | `timestamp_out_of_window` | Client clock is more than `replay_window_secs` off. With `clock_behind_secs=N` the proxy clock went back past its replay high-water mark: fix the proxy clock, never delete the replay file |
| 403 | `revoked_key` / `key_not_allowed` | Check the fingerprint against the policy lists |
| 403 | `envelope_signature_invalid` | Sign the exact bytes and request line sent |
| 403 | `nonce_replay` | Re-sign; never reuse an envelope |
| 403 | `jsonrpc_method_denied` | Method not in `allowed_methods` or not in the signer's `[[identity]]` list (`identity=` in detail), or the body failed the strict parse (`reason=duplicate_key`, `batch_not_supported`, `jsonrpc_version_not_2.0`, `unknown_member`, ...; see docs/AUTHORIZATION.md) |
| 403 | `jsonrpc_tool_denied` | `tools/call` tool not in the identity's or global `allowed_tools`; in secure mode no list means no tools |
| 415 | `content_type_rejected` | `Content-Type` is not exactly one `application/json` (optional `charset=utf-8`) |
| 405 | `method_not_allowed` | Only `POST` is proxied |
| 413 | `request_body_rejected` | Body exceeds `max_body_bytes` |
| 429 | `concurrency_limit` | More than `max_concurrent_requests` in flight |
| 431 | `request_headers_rejected` | Header block over 64 KiB |
| 502 | `tls_downgrade_blocked` | Upstream did not negotiate `X25519MLKEM768`; fix the server or set `allow_classical_fallback` |
| 502 | `upstream_error` (`send_ambiguous`) | The call **may have executed**. Check idempotency before re-issuing; the proxy never retries |
| 502 | `upstream_error` (other) | Connect, TLS, read failure or `request_timeout_secs` |
| 503 | `replay_state_error` (`cache_exhausted`, `persistence`, `poisoned`) | Raise `max_replay_entries` or fix the replay state disk |
| 503 | `clock_unavailable` | Host clock reads before 1970 |
| 503 | `stream_capacity_exceeded` | More than `max_concurrent_streams` relays |
| 503 | `q_sentinel_audit_failure` (body `error`) | The audit log cannot be written; fix the disk and restart |

Client-controlled text in `detail` (paths, methods, header names) is capped at
1 KiB in both the response and the audit log.

## Streams

SSE and chunked responses are relayed chunk by chunk. A stream that has
already started cannot be turned into an error status. It is cut, and a
`stream_aborted` entry is audited with one of these reasons: `byte_cap`,
`chunk_timeout`, `duration_cap`, `client_send_timeout`, `client_cancelled`,
`read_error`. Streamed connections are never pooled.

## Metrics

Fixed label sets; every series is present at zero.

```text
qsentinel_requests_total{outcome="ok"|"policy_override"|"sig_failure"|"replay"|"revoked"|"downgrade"|"upstream_error"|"body_too_large"|"method_not_allowed"|"replay_error"|"path_not_allowed"|"header_too_large"|"bad_framing"|"concurrency_limit"|"stream_capacity"|"jsonrpc_method_denied"|"jsonrpc_tool_denied"}
qsentinel_downgrade_blocks_total{reason="negotiated_group"}
qsentinel_sig_failures_total{reason="missing_headers"|"malformed_headers"|"stale_timestamp"|"invalid_signature"|"revoked_key"|"key_not_allowed"|"unsupported_version"}
qsentinel_replay_blocks_total
qsentinel_replay_errors_total{reason="cache_exhausted"|"persistence"|"poisoned"}
qsentinel_stream_aborted_total{reason="byte_cap"|"chunk_timeout"|"duration_cap"|"client_send_timeout"|"client_cancelled"|"read_error"}
qsentinel_audit_failures_total
qsentinel_active_streams
qsentinel_upstream_pool_reused_total
```

`clock_unavailable` is counted under `stale_timestamp`.

## Audit log

Each line is `{seq, ts_unix, event, detail, prev_hash, hash}`, where
`hash = SHA3-256(prev_hash || seq_le || ts_le || event || 0x1f || detail)`.

- The proxy refuses to start on a broken chain, a blank line, or a line over
  64 KiB. It holds an exclusive lock on the log, so a second proxy cannot open
  the same file.
- A rejection is answered only after its line is fsynced.
- Editing or deleting an entry is detected. Rewriting the whole file is
  detected only against an anchor: save the terminal hash somewhere the
  attacker cannot write, then run `audit-check --expect-hash`.
- If a write fails, the failure is printed and counted in
  `qsentinel_audit_failures_total`. With `audit_fail_closed = true` (the
  default) the client gets `503`. With `false` it gets the original rejection.
  The request is never forwarded because of an audit failure.
