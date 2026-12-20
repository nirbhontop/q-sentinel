# Verification report

This file sets the rules for verifying q-sentinel. It records **no results**:
a result committed here would be out of date by the next commit. The evidence
is the raw log that [`scripts/verify.sh`](scripts/verify.sh) writes, and that
log is never committed.

## 1. The log is git-ignored

The log lives at `.verification/last-run.log`. [`.gitignore`](.gitignore) has
the rule `/.verification/`, which ignores the whole directory, whatever the
file names. The generic `*.log` rule also matches it. Confirm with:

```sh
git check-ignore -v .verification/last-run.log
# expected: .gitignore:<line>:/.verification/   .verification/last-run.log
```

`scripts/verify.sh` runs `git check-ignore` itself before writing anything. If
the target path would be tracked by git, it refuses to write and exits 1.

## 2. Generating the log (mandatory)

An agent or workflow that claims anything about the state of this repository
must first run:

```sh
bash scripts/verify.sh            # writes .verification/last-run.log
```

The script writes, in order:

1. **Header**:
   - UTC timestamp
   - `git rev-parse HEAD` and `HEAD^{tree}`
   - a dirty flag, with `git status --porcelain` when the tree is dirty
   - `uname -srm`
   - `test_scope`: `linux` or `non-linux` (see section 2a)
   - the SHA-256 of `Cargo.lock` (`sha256sum`, or `shasum -a 256` on macOS)

   A field that cannot be read is written as `UNAVAILABLE`, and the run fails.
2. **Raw, unedited output** (stdout and stderr) of each step:
   - `rustc -Vv && cargo -V`
   - `cargo fmt --check`
   - `cargo clippy --all-targets -- -D warnings`
   - `cargo test --all-targets`
3. **The exit code of each step** (`=== EXIT: <step> = <code> ===`).
   `SKIPPED` means a required tool (`rustc` or `cargo`) was not found.
4. **A summary** that ends in `RESULT: PASS` or `RESULT: FAIL`.

Every step runs even if an earlier one fails, so the log shows all four. The
script exits 0 only if the header is complete and every step ran and exited 0.

### 2a. Host-OS test scope

`audit_fail_closed::test_unwritable_audit_sink_fails_closed` needs `/dev/full`.
It is compiled only on Linux, so it is **absent from any Windows or macOS
log**. The log states the scope twice:

- in the header: `test_scope: linux: includes …` or
  `test_scope: non-linux: EXCLUDES … not full coverage`;
- in the summary: `linux_only_audit_sink_test: ran, ok` or `not run`, with the
  host kernel name.

On Linux, a run where that test did not run and pass is a failure. On other
hosts, a passing result reads `RESULT: PASS (…; non-linux scope, Linux-only
audit-sink test not covered)`. Never cite a non-Linux log as proof of runtime
audit-sink fail-closed behavior. CI runs on `ubuntu-latest` and covers it.

Do not edit, trim or reformat the log. When quoting it, quote lines exactly
and give the `git_commit` from its header.

## 3. Failure rule

- If any step fails or is `SKIPPED`, or the log is missing, the repository is
  **not verified**. Say so, and quote the failing `=== EXIT ===` line and the
  error lines above it.
- Do not claim a passing score, "all tests pass", or "ready for review" unless
  the latest log says `RESULT: PASS` and its `git_commit` is the commit under
  discussion.
- If `git_dirty: yes`, the result describes the working tree, not the commit.
  State that.
- Do not fix this file to report a result. Re-run the script.

## 4. Security claims and their proof

Each verified claim names the enforcing code and the test that fails if it
regresses. The full ledger is [`docs/SECURITY-FINDINGS.md`](docs/SECURITY-FINDINGS.md);
the guarantee table is in [`README.md`](README.md). A claim counts as verified
only while the log shows the named test passing.

| Claim | Enforcing code | Test |
|---|---|---|
| Policy is immutable; unknown keys are rejected | [`src/policy/mod.rs`](src/policy/mod.rs) | `policy::tests::rejects_unknown_fields` ([`src/policy/tests.rs`](src/policy/tests.rs)) |
| Override headers are rejected | [`src/policy/eval.rs`](src/policy/eval.rs) `find_policy_override` | `test_blocks_prompt_injected_header_override` ([`forged_identity.rs`](tests/adversarial_harness/forged_identity.rs)) |
| Framing, truncated, 0-byte and oversized requests are rejected and never forwarded | [`src/proxy/framing.rs`](src/proxy/framing.rs), [`src/proxy/handler.rs`](src/proxy/handler.rs) | [`framing_bounds.rs`](tests/adversarial_harness/framing_bounds.rs) |
| Envelope v2 binds method, path, query, content type, timestamp, nonce, body; only ML-DSA-65 sizes accepted | [`src/proxy/enforce.rs`](src/proxy/enforce.rs) `verify_envelope`, [`src/crypto/envelope.rs`](src/crypto/envelope.rs) | [`forged_identity.rs`](tests/adversarial_harness/forged_identity.rs) |
| Secure mode is the default and refuses to start without signatures, a trusted key, persistent replay state, PQ-only TLS or fail-closed audit | [`src/policy/validate.rs`](src/policy/validate.rs) `validate_secure_mode`, [`src/policy/defaults.rs`](src/policy/defaults.rs) | `secure_mode::test_default_mode_is_secure_and_refuses_weak_startup` ([`secure_mode.rs`](tests/adversarial_harness/secure_mode.rs)), `policy::tests::secure_mode_refuses_every_weakening` ([`src/policy/tests.rs`](src/policy/tests.rs)) |
| Revocation beats the allowlist and every identity; per-identity methods and default-deny per-tool authorization | [`src/policy/eval.rs`](src/policy/eval.rs) `is_key_allowed`, `authorize` | [`policy_bypass.rs`](tests/adversarial_harness/policy_bypass.rs), `secure_mode::test_secure_mode_per_identity_and_per_tool_authorization` |
| Strict JSON-RPC parse: duplicate keys at any depth and non-2.0 shapes rejected; exactly one `application/json` content type | [`src/jsonrpc.rs`](src/jsonrpc.rs) `parse_request`, [`src/proxy/handler.rs`](src/proxy/handler.rs) | `secure_mode::test_duplicate_key_smuggling_is_blocked`, `test_only_one_json_content_type_is_forwarded`, `jsonrpc::tests::*` |
| Replay: retention through the last fresh second, fsync before accept, torn WAL handling | [`src/crypto/replay/`](src/crypto/replay/) | [`replay.rs`](tests/adversarial_harness/replay.rs), `nonce_outlives_its_last_fresh_second` ([`src/crypto/replay/tests.rs`](src/crypto/replay/tests.rs)) |
| `X25519MLKEM768` required; classical only by explicit opt-in | [`src/proxy/upstream/tls.rs`](src/proxy/upstream/tls.rs) | [`downgrade.rs`](tests/adversarial_harness/downgrade.rs) |
| No retry after a failed send; stream limits including slow client | [`src/proxy/handler.rs`](src/proxy/handler.rs), [`src/proxy/upstream/stream.rs`](src/proxy/upstream/stream.rs) | [`transport.rs`](tests/adversarial_harness/transport.rs) |
| Rejections are audited; audit write failure answers 503; corrupt or oversized logs refuse startup | [`src/audit.rs`](src/audit.rs), [`src/bounded_io.rs`](src/bounded_io.rs) | [`audit_fail_closed.rs`](tests/adversarial_harness/audit_fail_closed.rs) |
| `/healthz` and `/metrics` are 404 to a non-loopback peer unless `allow_remote_health_metrics` | [`src/proxy/mod.rs`](src/proxy/mod.rs) `peer_is_privileged` | `transport::test_health_and_metrics_hidden_from_non_loopback_peer` ([`transport.rs`](tests/adversarial_harness/transport.rs)) |
| Non-canonical timestamp spellings are rejected | [`src/proxy/enforce.rs`](src/proxy/enforce.rs) `verify_envelope` | `forged_identity::test_blocks_noncanonical_timestamp_spelling` ([`forged_identity.rs`](tests/adversarial_harness/forged_identity.rs)) |
| No `unsafe` code | `#![forbid(unsafe_code)]` in [`src/lib.rs`](src/lib.rs), [`src/main.rs`](src/main.rs) | the compiler |
| A clock before 1970 is an error | [`src/crypto/mod.rs`](src/crypto/mod.rs) `unix_secs` | `crypto::tests::clock_before_epoch_is_an_error_not_zero` ([`src/crypto/mod.rs`](src/crypto/mod.rs), `#[cfg(test)] mod tests`) |

### UNVERIFIED

No test in this repository proves these. Do not present them as guarantees.

- **UNVERIFIED:** correctness and side-channel safety of `ml-dsa`, `aws-lc-rs`
  and `rustls`. Nobody has reviewed them independently for this project.
- **UNVERIFIED:** constant-time behavior of fingerprint and audit-hash
  comparison. The code uses `subtle::ConstantTimeEq`, but no timing test exists.
- **UNVERIFIED:** fsync durability of the replay WAL and audit log. Skipping
  either `sync_data` call fails no test (mutations M14, M15). Only the weaker
  property is tested: the nonce is in the WAL file before the `200` is sent
  (`replay::test_nonce_is_in_wal_before_response`).
- **UNVERIFIED:** that no upstream *TCP connection* opens before checks pass.
  The tests observe HTTP requests only.
- **UNVERIFIED on Windows and macOS:** a runtime audit-sink failure answering
  503. `test_unwritable_audit_sink_fails_closed` needs `/dev/full` and runs on
  Linux only, and a log from Windows will not include it.
- **UNVERIFIED on Windows:** `keygen` file protection. On Unix,
  `test_keygen_file_modes_and_no_overwrite` checks modes `0600`/`0644`; no
  test checks Windows ACLs.
- **Smoke-fuzzed only:** four `cargo-fuzz` targets (`fuzz/README.md`), each
  run 60 s locally on Windows with no failure: `envelope` 719,066 runs,
  `jsonrpc_authorize` 280,152 (with the member-count oracle), `replay_wal`
  3,481, `audit_verify` 4,201. The last two are file-I/O bound. This is a
  smoke test, not a fuzzing campaign.
- **Partly enforced:** clock rollback. A forward jump followed by a
  correction cannot reopen replayed nonces (high-water mark, F41), and a
  rollback past one window is reported as `clock_behind_secs`. A clock that is
  wrong from the first start, and never jumps, is not detected.
