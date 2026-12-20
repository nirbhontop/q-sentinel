# Q-Sentinel Authorization Model

Applies to `main` after v0.4.3 (unreleased).

## 1. What is authorized

Every check below must pass before a request is forwarded. They run in this
order, and the first failure rejects and audits the request.

| Layer | What is checked | Where |
|-------|-----------------|-------|
| Authenticity | ML-DSA-65 envelope v2 signature | `src/proxy/enforce.rs` `verify_envelope`, `src/crypto/sig.rs` |
| Trust | Key fingerprint: revocation first, then `allowed_key_sha3` or an `[[identity]]` | `src/policy/eval.rs` `is_key_allowed` |
| Media type | Exactly one `Content-Type`, `application/json`, optional `charset=utf-8` | `src/proxy/handler.rs`, `enforce.rs` `is_json_content_type` |
| Parse | Strict JSON-RPC 2.0: no duplicate keys at any depth, one envelope shape | `src/jsonrpc.rs` `parse_request` |
| Method | Global `allowed_methods`, narrowed by the signer's identity | `src/policy/eval.rs` `authorize` |
| Tool | For `tools/call`: `params.name` in the identity's or global `allowed_tools` | `src/policy/eval.rs` `authorize` |
| Transport | TLS 1.3 upstream, `X25519MLKEM768` group | `src/proxy/upstream/tls.rs` |

A valid signature does **not** imply authorization, and a trusted key does
**not** get every method or tool.

## 2. Identities

An `[[identity]]` table binds one key fingerprint to a name and its grants:

```toml
allowed_methods = ["initialize", "notifications/initialized", "ping", "tools/list", "tools/call"]
allowed_tools = ["search"]            # global default for keys without their own list

[[identity]]
name = "code-assistant"               # written to the audit log on a denial
key_sha3 = "<64 hex chars from q-sentinel keygen>"
allowed_methods = ["initialize", "notifications/initialized", "tools/list", "tools/call"]
allowed_tools = ["read_file", "search"]

[[identity]]
name = "health-probe"
key_sha3 = "<64 hex chars>"
allowed_methods = ["ping"]            # no tools/call at all
```

Rules, all enforced at load (a violation is a startup error):

- `name` is 1–64 characters of `A-Z a-z 0-9 - _ .`, unique.
- `key_sha3` is a 64-character hex SHA3-256 digest, bound to one identity only.
- An identity's `allowed_methods` must be a subset of the global
  `allowed_methods`. It can narrow the global list, never widen it.
- Method and tool names are 1–128 characters with no control characters.
- Unknown keys in a table (for example `is_admin = true`) are rejected.

An identity key is a trusted key; it does not also need to be in
`allowed_key_sha3`. Revocation still wins. A key listed only in
`allowed_key_sha3` gets the global lists.

## 3. Tool authorization (default deny)

For `tools/call`, the tool is `params.name`, compared exactly (no case
folding, no trimming, no prefix match). The list that applies is the
identity's `allowed_tools` if it has one, else the global `allowed_tools`.

| Configured list | Secure mode | Development mode |
|---|---|---|
| Tool in the list | allowed | allowed |
| Tool not in the list | `403 jsonrpc_tool_denied` | `403 jsonrpc_tool_denied` |
| No list at all | `403 jsonrpc_tool_denied` | allowed (legacy behavior) |

`allowed_tools = []` denies every tool even in development mode.

## 4. Request parsing

The proxy authorizes its own parse of the body and forwards the exact bytes.
If the upstream parsed those bytes differently, it would execute a request
that was never authorized. These are rejected with
`403 jsonrpc_method_denied` and a `reason`:

| Body | `reason` |
|---|---|
| A repeated object key at any depth, compared after escape decoding (`"meth\u006fd"` repeats `"method"`) | `duplicate_key` |
| Not JSON, invalid UTF-8, lone surrogate, byte-order mark, trailing data, nesting > 128 | `body_not_json` |
| A JSON array (batch) | `batch_not_supported` |
| Not an object | `not_an_object` |
| `jsonrpc` missing or not exactly `"2.0"` | `jsonrpc_version_not_2.0` |
| `method` missing or not a string | `method_missing_or_not_string` |
| `id` not a string, number or null | `id_not_string_number_or_null` |
| `params` not an object or array | `params_not_object_or_array` |
| Any top-level member other than `jsonrpc`, `method`, `params`, `id` | `unknown_member` |
| `tools/call` without a string `params.name` | `tool_name_missing_or_not_string` |

Duplicate keys matter because parsers disagree: `serde_json`, JavaScript
`JSON.parse` and Python `json` keep the last value, while other parsers keep
the first or reject. `{"method":"admin/reset","method":"tools/list"}` would
otherwise be authorized as `tools/list`.

A body with any other media type, a charset other than UTF-8, or a second
`Content-Type` header gets `415 content_type_rejected`. Every `Content-Type`
value is forwarded, so a second one would reach the upstream unchecked.

## 5. Denial semantics

| Event | Status | `detail` example |
|---|---|---|
| `jsonrpc_method_denied` | 403 | `method=tools/list identity=health-probe`, or `reason=duplicate_key key=method` |
| `jsonrpc_tool_denied` | 403 | `tool=delete_everything identity=code-assistant` |
| `content_type_rejected` | 415 | `expected=application/json` |
| `key_not_allowed` | 403 | `fingerprint=<hex>` |

Each denial is audited in the hash-chained log and counted in
`qsentinel_requests_total{outcome=...}` (`jsonrpc_method_denied` also counts
`content_type_rejected`). `identity=` appears only when the signer has an
`[[identity]]`.

## 6. Policy simulation

```bash
q-sentinel policy validate --policy policy.toml
q-sentinel policy explain --policy policy.toml \
  --fingerprint <hex> --method tools/call --tool read_file
```

`explain` calls the same `authorize` function as the proxy.

## 7. What authorization does not cover

- **Tool arguments.** Which files a `read_file` tool may open belongs in the
  upstream MCP server.
- **Resource URIs.** `resources/read` is authorized by method only; the URI
  is not checked.
- **Time- or rate-based rules.** None.
- **Responses.** The proxy controls what reaches the upstream, not what the
  upstream returns or does on its own.
