# Q-Sentinel Transformation Plan

> **Archived, non-normative.** This file is a historical record. It may name
> files, versions or behavior that no longer exist. The normative documents are
> `docs/ENVELOPE-V2.md`, `docs/THREAT-MODEL.md` and the code.

Version: 0.4.0 target. Written after auditing the complete 0.3.1 codebase.

## 1. Current Architecture

A local HTTP proxy between an MCP client and an upstream MCP server. At
startup it loads an immutable TOML policy, then for every incoming `POST`:

1. Rejects policy-override headers, oversized header blocks, bad framing.
2. Checks path against `allowed_paths`.
3. Optionally verifies an ML-DSA-65 envelope v2 (method + path + query +
   content-type + timestamp + nonce + body-digest).
4. Checks the signer's key fingerprint against revocation and allowlist policy.
5. Records the nonce in a persistent WAL (persist-before-accept).
6. Establishes a TLS 1.3 upstream connection (X25519MLKEM768 required by
   default) and forwards the request.
7. Relays the response with resource limits and streaming controls.
8. Writes every rejection to a hash-chained audit log.

Modules: `policy.rs`, `crypto.rs` (envelope + replay), `audit.rs`,
`proxy.rs`, `main.rs` (CLI). Test suite: 54 unit tests + adversarial harness.

## 2. Verified Strengths

- Envelope v2 binds all routing fields; v1 is rejected outright.
- No-retry on ambiguous sends; `502 send_ambiguous` is audited.
- Persist-before-accept nonce WAL with exclusive lock.
- Hash-chained audit log detects interior edits; external anchor detects full
  rewrites.
- TLS 1.3 with hybrid key exchange enforced before any HTTP byte.
- Immutable policy—no runtime mutation possible through any input.
- Concurrency and streaming resource limits.
- Private key zeroized on drop.
- Exclusive file locks prevent concurrent writers.
- Good existing test coverage (~54 unit tests, adversarial harness).

## 3. Confirmed Weaknesses

### W1 — Empty allowlist silently trusts every key (Priority Zero)

In `policy.rs::is_key_allowed`: when `allowed_key_sha3` is empty, any
non-revoked ML-DSA-65 key is accepted. The comment in the policy file says
this, but the behavior is dangerous in production: an operator who forgets to
populate the allowlist leaves the proxy open to any agent that can generate a
key.

There is no distinction between a **development mode** (open allowlist ok)
and a **secure mode** (allowlist required or empty = deny all).

### W2 — No stable agent identity concept

Keys are fingerprints; there is no stable name bound to a key, no
multi-key identity, no key rotation with identity preservation. A rotated key
cannot prove it belongs to the same agent as its predecessor.

### W3 — No MCP-aware authorization

The proxy enforces that a request was signed by an allowed key. It does not
examine the JSON-RPC `method` field. A key allowed to call `tools/call` is
implicitly also allowed to call `initialize`, `tools/list`,
`resources/read`, and every other method. There is no per-method or
per-tool permission.

### W4 — No incoming TLS / client authentication

The incoming listener is plain HTTP. This is documented, but it means that
on any non-loopback deployment, all client traffic is observable in transit.

### W5 — No fuzzing targets

No `cargo-fuzz` targets exist for the envelope parser, canonicalization,
WAL loader, or audit verifier.

### W6 — No CI pipeline

No GitHub Actions workflow exists. There is a manual test checklist in
AGENTS.md but no automated enforcement.

### W7 — No TypeScript / client SDK

Developers must manually construct `X-QSentinel-*` headers. There is no
signing middleware.

### W8 — Missing key lifecycle CLI commands

Only `keygen` exists. There are no `identity create`, `identity revoke`,
`identity rotate`, or `identity inspect` commands.

### W9 — No dependency audit

`cargo audit` is not run; N2 in SECURITY-FINDINGS.md.

## 4. Security Risks

| Risk | Severity | From |
|------|----------|------|
| Empty allowlist accepts any self-generated key | High | W1 |
| No method-level authorization; any signer can call any tool | High | W3 |
| Incoming traffic interceptable on remote deploys | Medium | W4 |
| Unverified dependencies (CVEs) | Medium | W9 |
| No fuzzing; parser bugs uncaught | Medium | W5 |
| Key rotation loses identity continuity | Low-Medium | W2 |

## 5. Prioritized Implementation Plan

### Phase 1 — Trust model and secure defaults (this pass)

**Goal:** fix W1 and W3; these are the highest-impact security improvements.

1. Add `deployment_mode` to policy: `"development"` (current behavior) or
   `"secure"` (empty allowlist = reject all; required for production).
2. Add `identities` table to policy: `fingerprint -> { name, description }`.
   This binds a human-readable label to a key; a future `allowed_methods`
   field will scope per-identity permissions.
3. Add `allowed_methods` to policy: a global list of JSON-RPC methods the
   proxy will forward. Default: `["initialize","tools/list","tools/call",
   "resources/list","resources/read","prompts/list","prompts/get",
   "ping","notifications/cancelled"]`.
4. Parse the JSON-RPC `method` field from the request body after signature
   verification; reject methods not in `allowed_methods`.
5. Extend the audit log with the method name for authorized requests.
6. Add `q-sentinel policy validate` and `q-sentinel policy explain` stubs.

### Phase 2 — CI pipeline

1. `.github/workflows/ci.yml` with `fmt`, `clippy`, unit tests, adversarial
   harness, `cargo audit`.

### Phase 3 — Identity lifecycle CLI

1. `identity create`: generate a keypair and register a name.
2. `identity inspect <fingerprint>`: print key info without exposing the seed.
3. `identity list`: list registered identities from the policy.
4. `identity revoke <fingerprint>`: add to `revoked_key_sha3`.

### Phase 4 — Fuzzing targets

1. `fuzz/fuzz_targets/envelope_parse.rs`.
2. `fuzz/fuzz_targets/policy_parse.rs`.
3. `fuzz/fuzz_targets/audit_verify.rs`.

### Phase 5 — TypeScript SDK (future)

Canonical envelope v2 implementation in TypeScript with cross-language test
vectors.

## 6. Breaking Changes

- Adding `deployment_mode` to policy with no default would break existing
  policies. We default it to `"development"` so existing configurations keep
  working, but document that production use should switch to `"secure"`.
- Adding `allowed_methods` with a broad default means no existing behavior
  changes unless operators restrict it.

## 7. Migration Requirements

Operators upgrading to 0.4.x:
1. Add `deployment_mode = "secure"` to `policy.toml` and populate
   `allowed_key_sha3` with the agent fingerprints (or the proxy will reject
   all requests in secure mode).
2. Optionally add `allowed_methods` to restrict what JSON-RPC methods pass.
3. Run `q-sentinel policy validate --policy policy.toml` to check the file.

## 8. Acceptance Criteria for Phase 1

- [ ] `deployment_mode = "secure"` with an empty allowlist rejects all requests.
- [ ] `deployment_mode = "development"` preserves existing open-allowlist behavior.
- [ ] A request whose JSON-RPC method is not in `allowed_methods` is rejected
      (403) and audited before forwarding.
- [ ] `q-sentinel policy validate` exits 0 on a valid policy, non-zero with a
      message on invalid.
- [ ] All 54 existing tests continue to pass.
- [ ] New tests cover the deployment mode and method authorization.

## 9. What This Plan Does Not Claim

- Full MCP compatibility is not demonstrated until an interoperability test
  runs against a real MCP client and server.
- The TypeScript SDK is not in scope for Phase 1.
- Fuzzing results are not available until `cargo-fuzz` targets are written
  and run.
- Incoming TLS is a significant architectural change and is deferred.
- FIPS certification is out of scope for this codebase.
