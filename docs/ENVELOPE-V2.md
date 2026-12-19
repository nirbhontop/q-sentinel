# q-sentinel envelope v2 — signed message specification

Status: normative for q-sentinel 0.3.0 and later. Envelope v1 is rejected.

## 1. Purpose

The envelope binds a detached ML-DSA-65 signature to the request **as it will
be forwarded**, not just to its body. A signature that verifies for
`POST /mcp?x=1` must not verify for `GET /mcp?x=2`, a different content type, a
different timestamp, a different nonce, or a different body.

## 2. Wire headers

All five headers are required on every request when `require_ml_dsa = true`.
Header names are matched case-insensitively per HTTP; values are case-sensitive
except where stated.

| Header | Value | Limit |
|---|---|---|
| `X-QSentinel-Version` | literal `2` | exactly `2` |
| `X-QSentinel-Sig` | lowercase or uppercase hex of the 3309-byte ML-DSA-65 signature | exactly 6618 hex chars |
| `X-QSentinel-PubKey` | hex of the 1952-byte ML-DSA-65 verifying key | exactly 3904 hex chars |
| `X-QSentinel-Timestamp` | canonical decimal Unix seconds | `u64`, no leading zeros |
| `X-QSentinel-Nonce` | 32 lowercase hex chars (16 random bytes) | exactly 32 |

Each header must appear **exactly once**. Zero occurrences is
`envelope_headers_missing`; more than one is `envelope_headers_malformed`.
A header value that is not valid for its field is `envelope_headers_malformed`.
Any version other than `2` is `envelope_version_unsupported`. These rejections
happen before signature verification and before the upstream is contacted.

The proxy accepts only lowercase nonce hex on the wire. Uppercase hex is
well-formed hex but is not canonical; it is rejected rather than normalized, so
there is exactly one wire representation per nonce.

## 3. Canonical message

```
message =
    "q-sentinel-envelope-v2\n"          (23 bytes, ASCII)
 || u32_be(len(method))        || method
 || u32_be(len(path))          || path
 || u32_be(len(query))         || query
 || u32_be(len(content_type))  || content_type
 || u32_be(len(timestamp))     || timestamp
 || u32_be(len(nonce))         || nonce
 || u32_be(len(body_digest))   || body_digest
```

- Seven fields, fixed order, each prefixed with a 4-byte big-endian length.
- `body_digest` is the **raw 32-byte** SHA3-256 digest of the exact request body
  bytes. It is not hex-encoded inside the message.
- The domain string is part of the message and is not length-prefixed.
- There is no separator byte. Length prefixes make every boundary unambiguous
  even when a field is empty or contains bytes that look like a separator.
- The full message length is `23 + 7*4 + sum(field lengths)`.

### 3.1 Field canonicalization

| Field | Rule |
|---|---|
| `method` | ASCII-uppercased; result must be non-empty, at most 16 bytes, and every byte must be `A`–`Z`. `POST`, `post`, and `PoSt` all canonicalize to `POST`. |
| `path` | Must start with `/`, at most 2048 bytes, no `?`, no `#`, no ASCII control bytes. The percent-encoded form is signed as transmitted; it is not decoded. |
| `query` | Exact query string without the leading `?`, at most 4096 bytes, no `#`, no ASCII control bytes. Empty string is valid and distinct from any non-empty query. |
| `content_type` | Exact single `content-type` header value, 1–256 bytes, printable ASCII only. Parameters such as `; charset=utf-8` are part of the signed value. |
| `timestamp` | Decimal `u64` Unix seconds, rendered by the standard decimal conversion. The proxy parses the header and re-renders it; a mismatch (leading zero, `+` sign, whitespace) is rejected. |
| `nonce` | Exactly 16 bytes, written as 32 lowercase hex characters. |
| `body` | Exact bytes after the proxy's bounded read. No JSON reserialization, no whitespace normalization, no decompression. |

A request whose header values canonicalize differently from what is signed —
for example, a signed path of `/other` sent to `/mcp` — fails signature
verification because the verifier rebuilds the message from the actual request.

## 4. Verification sequence

The proxy performs these checks in order. Any failure produces the stated
audit event and no upstream connection.

1. Method is `POST` → `method_not_allowed`.
2. No policy-override header → `policy_override_attempt`.
3. Header block ≤ 64 KiB → `request_headers_rejected`.
4. No absolute-form target, valid framing → `request_framing_rejected`.
5. Path ∈ `allowed_paths` → `path_not_allowed`.
6. Request concurrency permit available → `concurrency_limit`.
7. `Content-Length` (if present) ≤ `max_body_bytes`, body read ≤ limit →
   `request_body_rejected`. A body that ends before its declared length or
   breaks mid-read → `request_framing_rejected` (`reason=incomplete_body`).
8. Version header is exactly `2` → `envelope_version_unsupported` or
   `envelope_headers_missing`.
9. Timestamp, nonce, content type, key and signature headers are each present
   once, within limits, and canonical → `envelope_headers_malformed`. Key and
   signature hex lengths are checked before decoding (3904 and 6618 hex
   characters).
10. Key fingerprint not revoked → `revoked_key`; allowed by policy →
    `key_not_allowed`.
11. Timestamp within `replay_window_secs` of local time, inclusive at both
    edges → `timestamp_out_of_window`. If the system clock reads before the
    Unix epoch, freshness cannot be judged → `503 clock_unavailable`.
12. ML-DSA-65 signature verifies over the canonical message →
    `envelope_signature_invalid`.
13. Nonce is persisted (fsynced when a WAL is configured), then inserted →
    `nonce_replay`, or `replay_state_error` on persistence failure. Nothing is
    inserted if persistence fails. An accepted nonce is retained until
    `now + 2 * replay_window_secs + 1`: its timestamp may be up to one window
    ahead of `now`, so it stays fresh through `now + 2 * window` inclusive.
14. Request is forwarded.

Steps 1–13 all run in `proxy_handler` before `forward` is called, and
`forward` is what opens or reuses the upstream connection. Tests check this
at the HTTP level: the mock upstream receives no request after any rejection.
No test observes TCP connects directly. Step 13 is the only step that changes
replay state. Any rejection in steps 1–13 also appends to the audit log.

## 5. Worked example

Inputs:

```
method        POST
path          /mcp
query         (empty)
content_type  application/json
timestamp     1700000000
nonce         00112233445566778899aabbccddeeff
body          {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ping","arguments":{}}}
```

`SHA3-256(body) = 72baf52d7ce57bd42d3f464fbde9f8b8d8c62038ea2041bed51ee1957a4f0546`

The exact 149-byte message to sign, hex:

```
712d73656e74696e656c2d656e76656c6f70652d76320a
00000004504f5354
000000042f6d6370
00000000
000000106170706c69636174696f6e2f6a736f6e
0000000a31373030303030303030
000000203030313132323333343435353636373738383939616162626363646465656666
0000002072baf52d7ce57bd42d3f464fbde9f8b8d8c62038ea2041bed51ee1957a4f0546
```

ML-DSA-65 signing is randomized, so there is no single expected signature. Any
correct implementation must produce a signature that verifies over exactly
these bytes; a signature over any different byte string must fail.

## 6. Migration from v1

v1 signed only `timestamp`, `nonce`, and `SHA3-256(body)` under the domain
`q-sentinel-envelope-v1\n`. It did not bind the method, path, query, or content
type, so a signed request could be re-targeted within the proxy's routing
surface. v2 closes that gap.

- There is no version negotiation and no downgrade path. A request without
  `X-QSentinel-Version: 2` is rejected.
- `q-sentinel sign` emits v2 headers and accepts `--method`, `--path`,
  `--query`, and `--content-type`.
- Clients must sign the method, path, and query they actually send. A client
  that signs `/mcp` but sends `/mcp/` will be rejected; path matching and
  signing are exact.
- Roll out client and proxy together. A v1 client against a 0.3.0 proxy fails
  closed with `envelope_headers_missing`; a v2 client against a 0.2.x proxy
  fails because 0.2.x does not read the version header. This is intentional.

## 7. Security notes

- **No field ambiguity.** Length prefixes eliminate delimiter-injection
  classes of bug (for example, a query containing `\n` and a forged timestamp).
  Control characters are rejected anyway.
- **No duplicate header ambiguity.** Every signed header is required exactly
  once. `HeaderMap::get_all` is counted; the proxy never picks "the last one".
- **No canonicalization ambiguity.** The timestamp must survive a parse and
  re-render; the nonce must be lowercase on the wire; the method is uppercased
  by both signer and verifier.
- **No body ambiguity.** The digest covers the exact bytes forwarded. The proxy
  buffers the body first and re-frames it for the upstream; it never forwards a
  client `Content-Length` or `Transfer-Encoding`, so the bytes verified are the
  bytes sent.
- **No silent downgrade.** The version header is explicit and mandatory.
- **Key identity is policy input.** The verifying key travels in the header, but
  it is only trusted if its SHA3-256 fingerprint is not revoked and, when an
  allowlist is configured, is listed. A valid signature from an unknown key is
  still rejected under an allowlist.
- **Replay is durable before acceptance.** With `replay_state_path`, the nonce
  record is appended, flushed, and `sync_data`-ed before the request is
  forwarded. `record_nonce` returns only after the sync, and
  `verify_envelope` calls it before `forward`; that order is the guarantee.
  There is no crash-injection test. A torn record at the end of the WAL is
  truncated on load (`test_torn_replay_wal_across_restart`). An unterminated
  tail longer than one record is refused at startup, not truncated.
