# AGENTS.md

Contributor contract for coding agents. Module layout and enforcement
guarantees are in `README.md`; operating the proxy is in `SKILL.md`. Rust
edition 2021, MSRV 1.85.

## Gates

Run these before pushing. CI runs the same checks and fails on any of them,
including format drift:

```
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --release            # fat LTO, slow build
```

Fuzz targets live in `fuzz/` (a separate workspace, nightly; see
`fuzz/README.md`). CI runs each for 60 s.

A CI test filter must match exactly one test. A filter that matches nothing
passes silently.

## Invariants that must not regress

Each invariant has a test. Changing one means changing that test on purpose.

- **Fail closed.** An error in verification, replay recording, the clock or an
  audit write rejects the request. An audit failure answers `503` unless
  `audit_fail_closed = false`. Nothing is forwarded because of an error.
- **No silent fallbacks.** No `unwrap_or(0)` on time, and no ignored `Result`
  on a write or rollback. If an append fails and rolling it back also fails,
  refuse further writes.
- **Bounded input.** Every untrusted length is capped before allocation:
  headers, body, envelope fields, stream bytes, audit `detail`
  (`MAX_DETAIL_BYTES`), state-file lines (`bounded_io`), and live replay
  entries.
- **Durability.** A nonce is fsynced before the request is accepted. Group
  commit is allowed; acknowledging before the sync is not. A rename or a new
  state file syncs its directory (`durable::sync_parent_dir`, Unix).
- **Replay retention.** A nonce is kept until `now + 2·window + 1`
  (`nonce_outlives_its_last_fresh_second`), recomputed on load for the
  current window from its signed timestamp. A timestamp older than the
  persisted high-water mark minus the window is stale
  (`forward_clock_jump_cannot_reopen_pruned_nonces`).
- **No retry** after a failed upstream send (`502 send_ambiguous`).
- **Immutable policy.** No header, JSON-RPC field or upstream response changes
  it. Unknown keys are rejected. Revocation beats the allowlist.
- **Secure by default.** An omitted `deployment_mode` is secure mode, which
  refuses to start without signatures, a trusted key, `replay_state_path`,
  PQ-only TLS and fail-closed audit (`secure_mode_refuses_every_weakening`).
- **Default-deny authorization.** An identity can only narrow the global
  method list; `tools/call` is denied in secure mode unless the tool is listed
  (`tools_are_default_deny_in_secure_mode`).
- **One parse.** Authorization uses `jsonrpc::parse_request`, which rejects
  duplicate keys at any depth; the forwarded bytes are the parsed bytes
  (`test_duplicate_key_smuggling_is_blocked`).
- **PQ TLS.** New upstream connections must negotiate `X25519MLKEM768` unless
  `allow_classical_fallback = true`.
- **Reactor hygiene.** WAL and audit fsync run under `spawn_blocking`.
- **Key cache.** The decoded verifying-key cache (`src/crypto/sig.rs`) holds
  public data only, is bounded, and never changes a verdict.
- **Wire format.** Changing the signed message means updating
  `docs/ENVELOPE-V2.md`, the version header and the tests together.

## Process

- Keep changes minimal and add no dependency without a reason.
- Every behavior change gets a test: unit tests beside the code (or in the
  module's `tests.rs`), live cases in `tests/adversarial_harness/<threat>.rs`.
- Record each fixed issue in `docs/SECURITY-FINDINGS.md` with its proof.
- Report measurements as measured. Never quote a number you did not run.
- Commits are authored by the repository owner only. Add no `Co-Authored-By`
  trailer or tool attribution to commits or releases.
- Fetch before pushing, since the owner also edits on GitHub. Never
  force-push `main` unless asked.

## Website and releases

- The site is `index.html` on the separate `website` branch, which also holds
  its `vercel.json`. A push there deploys https://q-sentinel-mcp.vercel.app.
  `main` has no site files.
- A release is: bump `version` in `Cargo.toml` and `Cargo.lock`, wait for CI to
  pass, push tag `vX.Y.Z`, then create a GitHub release with
  `q-sentinel-X.Y.Z-windows-x86_64.zip` and `checksums.txt` (SHA-256).
