# Q-Sentinel Authorization Model

Version: 0.4.0-dev.

## 1. What is authorized

Q-Sentinel enforces three separate checks in order. All must pass before a
request is forwarded:

| Layer | What is checked | Where |
|-------|-----------------|-------|
| Transport | TLS 1.3 upstream, X25519MLKEM768 group | `src/proxy/upstream/tls.rs` |
| Authenticity | ML-DSA-65 envelope v2 signature | `src/proxy/enforce.rs` / `src/crypto/sig.rs` |
| Identity | Key fingerprint against allowlist / revocation | `src/policy/eval.rs` |
| Method | JSON-RPC `method` against `allowed_methods` | `src/proxy/enforce.rs` |

A valid signature does **not** imply authorization. A key on the allowlist
does **not** automatically have permission to call every method.

## 2. What is NOT yet enforced (limitations)

- **Tool-level authorization.** For `tools/call`, the specific tool being
  invoked is not checked. Any allowed key with `tools/call` permission can
  invoke any tool. Per-tool authorization is a planned future improvement.
- **Resource-level authorization.** For `resources/read`, the specific
  resource URI is not checked.
- **Per-identity method permissions.** All keys share the same
  `allowed_methods` list. There is no way to give key A permission to
  `tools/call` but deny the same to key B.
- **Conditional authorization.** There is no support for time-based or
  request-count-based authorization rules.

## 3. Method authorization

The `allowed_methods` policy field lists the JSON-RPC `method` values the
proxy will forward. The check runs after signature verification on the
already-buffered body.

Default allowed methods (all standard MCP methods from the 2024-11-05 spec):

```
initialize, ping
tools/list, tools/call
resources/list, resources/read, resources/subscribe, resources/unsubscribe
prompts/list, prompts/get
logging/setLevel
completion/complete
roots/list
sampling/createMessage
notifications/initialized, notifications/progress, notifications/message
notifications/resources/updated, notifications/resources/list_changed
notifications/tools/list_changed, notifications/prompts/list_changed
notifications/roots/list_changed, notifications/cancelled
```

Restricting to a smaller set:

```toml
allowed_methods = [
  "initialize",
  "tools/list",
  "tools/call",
  "ping",
]
```

An empty list rejects every request with `403 jsonrpc_method_denied`.

## 4. Denial semantics

A denied method returns HTTP 403 with:

```json
{
  "error": "q_sentinel_blocked",
  "event": "jsonrpc_method_denied",
  "detail": "method=tools/call"
}
```

The denial is audited in the hash-chained audit log and counted in the
`qsentinel_requests_total{outcome="jsonrpc_method_denied"}` metric.

Requests with no parseable JSON body, or no string `method` field, are also
denied with a reason code in the `detail` field. This is intentional: the
proxy cannot safely authorize what it cannot read, and batch JSON-RPC (array
bodies) is not part of the MCP spec.

## 5. Authorization decision log

Every denied request produces an audit entry:

```json
{
  "seq": 42,
  "ts_unix": 1700000000,
  "event": "jsonrpc_method_denied",
  "detail": "method=admin/reset",
  "prev_hash": "...",
  "hash": "..."
}
```

The `q-sentinel audit-check` command verifies the chain.

## 6. Policy simulation

```bash
# Validate a policy file
q-sentinel policy validate --policy policy.toml

# Check whether a method is permitted
q-sentinel policy explain --policy policy.toml --method tools/call

# Check whether a key fingerprint is trusted
q-sentinel policy explain --policy policy.toml --fingerprint aabb...64chars
```

## 7. What authorization does not cover

- Authorization of tool arguments (e.g., restricting which files a file-read
  tool can access). This belongs in the upstream MCP server.
- Preventing information leakage through error responses. The proxy returns
  fixed-shape error bodies; the upstream may return anything.
- Preventing a compromised upstream from performing side effects autonomously.
  Q-Sentinel controls what reaches the upstream; it cannot control what the
  upstream does on its own.
