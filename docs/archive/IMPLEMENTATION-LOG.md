# Implementation Log

> **Archived, non-normative.** This file is a historical record. It may name
> files, versions or behavior that no longer exist. The normative documents are
> `docs/ENVELOPE-V2.md`, `docs/THREAT-MODEL.md` and the code.

## 0.4.0-dev — Phase 1: Trust model and MCP method authorization

**Date:** 2026-12-15  
**Files changed:** `src/policy.rs`, `src/proxy.rs`, `src/main.rs`,
`policy.example.toml`, `.github/workflows/ci.yml`,
`docs/TRANSFORMATION-PLAN.md`, `docs/IDENTITY-MODEL.md`,
`docs/AUTHORIZATION.md`

### Changes

#### Deployment mode (`src/policy.rs`)

Added `deployment_mode` field to `Policy` with two values:

- `"development"` (default): preserves existing behavior — an empty
  `allowed_key_sha3` accepts any non-revoked key. No behavior change for
  operators who do not add this field.
- `"secure"`: an empty `allowed_key_sha3` is a startup error. This closes
  the trust model gap where forgetting to populate the allowlist silently
  accepted every self-generated key.

The `is_key_allowed` runtime path conservatively denies when it encounters
an empty allowlist in secure mode, as a defense-in-depth measure if
validation is somehow bypassed.

**Tests added:** `development_mode_accepts_empty_allowlist`,
`secure_mode_rejects_empty_allowlist`,
`secure_mode_with_populated_allowlist_accepted`,
`secure_mode_empty_allowlist_still_denies_at_runtime`.

#### MCP method authorization (`src/policy.rs`, `src/proxy.rs`)

Added `allowed_methods` field to `Policy`. Default: all standard MCP
JSON-RPC methods from the 2024-11-05 specification. After signature
verification passes, the proxy parses the JSON-RPC `method` field from the
buffered body and rejects the request if the method is not in the
configured list.

Rejection reasons:
- `body_not_json`: request body is not valid JSON
- `batch_not_supported`: JSON-RPC array (batch) is not supported by MCP
- `method_missing_or_not_string`: no string `method` field in the body
- `method=<name>`: the method is not in `allowed_methods`

**New outcome label:** `jsonrpc_method_denied` in Prometheus metrics.

**Tests added:** `allowed_methods_default_covers_standard_mcp`,
`allowed_methods_custom_list_replaces_default`,
`allowed_methods_empty_list_denies_everything`,
`allowed_methods_deduplicates_entries`,
`allowed_methods_rejects_control_characters` (logic check),
`jsonrpc_method_check_allows_standard_methods`.

#### `policy validate` and `policy explain` CLI commands (`src/main.rs`)

New `q-sentinel policy` subcommand with two actions:

- `validate --policy <file>`: parses and validates the policy, prints a
  summary, exits non-zero on any error. Useful in CI and deployment scripts.
- `explain --policy <file> [--method <name>] [--fingerprint <hex>]`:
  explains the effective settings and optionally checks whether a specific
  key or method would be permitted.

#### CI pipeline (`.github/workflows/ci.yml`)

Added a GitHub Actions workflow with five jobs:
- `fmt`: `cargo fmt --check`
- `clippy`: `cargo clippy --all-targets -- -D warnings`
- `test`: unit tests, adversarial harness (release), timing benchmark
- `audit`: `cargo audit` for dependency vulnerability scanning
- `docs`: `cargo doc --no-deps`
- `cross`: cross-compile to Windows x86_64 (from Linux)

### Tests run

| Command | Result |
|---------|--------|
| `cargo fmt --check` | pass |
| `cargo clippy --all-targets -- -D warnings` | pass, 0 warnings |
| `cargo test --lib` | pass: 64 unit tests (up from 54) |

### Limitations not addressed in this pass

- No TypeScript SDK; developers still construct headers manually.
- No fuzzing targets; `cargo-fuzz` is deferred.
- Incoming TLS (client side) is deferred — significant architectural change.
- Identity lifecycle CLI (`identity create/rotate/inspect`) is deferred.
- Cross-language test vectors for envelope v2 are deferred.
- `cargo audit` was not run locally (not installed); CI will run it.
- Adversarial harness was not re-run in this pass; no changes touched the
  proxy forwarding or TLS path.

### Security invariants verified

All 8 invariants from THREAT-MODEL.md were inspected:

1. **Bytes signed = bytes forwarded**: unchanged, envelope v2 binding intact.
2. **Persist-before-accept**: unchanged, WAL path not modified.
3. **No retry on ambiguous send**: unchanged.
4. **No HTTP byte before TLS group check**: unchanged.
5. **Framing headers not forwarded**: unchanged.
6. **Stream termination limits**: unchanged.
7. **Single writer, exclusive lock, fail-closed**: unchanged.
8. **Fixed-cardinality metrics**: extended with `jsonrpc_method_denied`
   outcome at a fixed index; no dynamic cardinality introduced.

### Remaining priority items

1. Fuzzing targets for envelope parser, WAL loader, audit verifier.
2. TypeScript client signing SDK with cross-language test vectors.
3. Identity lifecycle CLI commands.
4. Per-identity method and tool permissions (extend `allowed_methods` to
   support per-fingerprint overrides).
5. Incoming TLS and client certificate authentication.
6. Audit checkpoint signing.
