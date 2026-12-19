# AGENTS.md

Guidance for coding agents working in this repository. For using q-sentinel as a
tool (deploying, signing, debugging rejections), read `SKILL.md` instead.

## What this is

q-sentinel is a fail-closed local proxy and ML-DSA-65 envelope verifier for MCP
JSON-RPC traffic, written in Rust (edition 2021, MSRV 1.85). Versions 0.3.0 and
later use envelope v2. Do not change the signed message layout without updating
`docs/ENVELOPE-V2.md`, the version header, and the tests together.

## Layout

```
src/policy/mod.rs      Policy struct, defaults, load/parse, accessors, tests
src/policy/validate.rs load-time validation and normalization
src/policy/eval.rs     revocation/allowlist precedence, path/method checks, overrides
src/policy/error.rs    PolicyError
src/crypto/mod.rs      constants, CryptoError, EnvelopeContext, generate_nonce, unix_now
src/crypto/envelope.rs envelope v2 canonical message builder
src/crypto/keys.rs     body_digest, fingerprint helpers
src/crypto/replay.rs   ReplayGuard — nonce WAL, TTL eviction, group-commit fsync
src/crypto/sig.rs      EnvelopeKeypair, verify_signature (ML-DSA-65)
src/crypto/kem.rs      empty placeholder (TLS group checks live in src/proxy/upstream.rs)
src/audit.rs           locked SHA3-256 hash-chained JSONL audit log
src/proxy/             axum server, upstream pool, TLS group enforcement, streaming
src/main.rs            CLI: keygen, proxy, sign, audit-check
tests/adversarial_harness.rs         thin entry point (uses #[path] to load submodules)
tests/adversarial_harness/helpers.rs shared mock upstream, proxy guard, sign helpers
tests/adversarial_harness/*.rs       threat-scoped test modules (transport, replay, …)
site/index.html        static project page (served by Vercel, see below)
docs/                  envelope spec, threat model, security findings
docs/archive/          superseded planning and implementation logs (non-normative)
```

## Commands

CI runs these, in this order. Run all of them before pushing:

```
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --release
```

`cargo fmt` fixes formatting. CI fails on format drift even when tests pass.
The release profile uses fat LTO, so a release build is slow (about 2 minutes).
Verification timing: `cargo test --release --lib -- --nocapture verify_cost`.

## Invariants that must not regress

- Fail closed. Any error in verification, replay recording or audit writing must
  reject the request (audit writes answer `503` unless `audit_fail_closed =
  false`).
- A nonce is durable (fsynced) before the request is accepted. Group commit is
  allowed; acknowledging before the sync is not.
- A failed upstream send is never retried. It answers `502 send_ambiguous`.
- Policy is immutable after load. No header, JSON-RPC field or upstream response
  may change it. Unknown policy keys are rejected.
- Revocation beats the allowlist.
- New upstream connections must negotiate `X25519MLKEM768` unless
  `allow_classical_fallback = true`.
- Blocking disk work (WAL and audit fsync) runs under `spawn_blocking`, not on
  the async reactor.
- The decoded verifying-key cache in `src/crypto/sig.rs` holds public data only and is
  bounded. It must never change a verification verdict.

## Style and process

- Keep changes minimal and match the surrounding code. Do not add dependencies
  without a reason; this is a security tool.
- Add a test with every behavior change. Adversarial cases go in
  `tests/adversarial_harness.rs`; unit tests live beside the code.
- Report measurements as measured. Do not claim a speedup you did not run, and
  say when a change showed no gain (the nonce-WAL group commit showed none on a
  fast NVMe disk).
- Commits are authored by the repository owner only. Do not add
  `Co-Authored-By` trailers or any tool attribution to commits or releases.
- Do not force-push `main` without the owner asking for it. Fetch first, since
  the owner also edits on GitHub.

## Website and releases

- `site/index.html` is a self-contained static page. `vercel.json` at the repo
  root serves `site/`. The live URL is https://q-sentinel-mcp.vercel.app.
- Pushing to `main` triggers a Vercel deployment through the GitHub
  integration. Keep `vercel.json` pointing at `site/`, or the site returns 404.
- A release is a git tag `vX.Y.Z` plus a GitHub release. Earlier releases attach
  `q-sentinel-X.Y.Z-windows-x86_64.zip` and `checksums.txt`. Bump `version` in
  `Cargo.toml` (and `Cargo.lock`) first.
