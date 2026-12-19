# q-sentinel security findings

Sections F1–F16, P1–P6 and N1–N7 record the 0.3.0 hardening pass. Later
passes are appended under "0.4.x findings" and update earlier entries in place
where their status changed.

Scope of the original pass: the 0.3.0 hardening pass over the local enforcing proxy, envelope
verifier, replay store, audit log, and CLI. This document records what was
changed, how it was verified, and what remains.

Classification:

- **Fixed** — the defect is closed and covered by a regression test.
- **Partially fixed** — the practical exploit path is closed, but a residual
  property depends on a dependency or operator action.
- **Not fixed / external** — out of reach for this codebase or requiring
  independent review.

The guiding metric is exploit difficulty, not the appearance of completeness.
Where a test cannot prove a property, that is stated.

## Fixed

### F1. Envelope did not bind request routing

The v1 signature covered only timestamp, nonce, and body digest. A signed
request could be re-targeted to a different method, path, query, or content
type as long as the body and headers traveled with it.

**Fix:** envelope v2 binds method, path, query, content type, timestamp, nonce,
and body digest under the domain `q-sentinel-envelope-v2\n`, with length-prefixed
fields. v1 is rejected outright; `X-QSentinel-Version: 2` is required.

**Tests:** `every_bound_field_is_authenticated`, `field_boundaries_are_unambiguous`,
`test_blocks_path_query_and_content_type_substitution`,
`test_blocks_method_substitution`, `test_blocks_wrong_envelope_version`.

### F2. Ambiguous upstream send was retried

A pooled-connection send failure was retried once on a fresh connection. If the
first request had reached the upstream and only the response path failed, a
side-effecting JSON-RPC call could execute twice.

**Fix:** automatic retry removed entirely. Any send failure that cannot prove
zero bytes were written returns `502` with detail `send_ambiguous`, is audited,
and is never re-sent. Only failures known to precede any HTTP byte (TLS group
downgrade, TCP/TLS handshake failure) discard the connection safely.

**Test:** `test_ambiguous_send_is_not_retried` asserts the mock upstream
receives the ambiguous request exactly once and the proxy does not re-send.

### F3. Replay nonce could be acknowledged before durable persistence

The WAL append was not ordered as persist-before-accept, and a crash could
leave a suffix that was ambiguous on reload.

**Fix:** append → flush → `sync_data` → insert into the in-memory set → forward.
A persistence error inserts nothing and fails closed; a short or failed append
is truncated back to the previous durable length. On load, a single incomplete
trailing record is truncated (never acknowledged); blank lines, malformed
records, and oversized live state fail startup.

**Tests:** `replay_state_survives_restart`, `malformed_replay_state_fails_closed`,
`blank_replay_state_line_fails_closed`, `incomplete_trailing_record_is_truncated`,
`oversized_replay_state_on_load_fails_closed`, `wal_compacts_after_twice_the_capacity`.

### F4. Replay state had no cross-process exclusion

Two proxy processes pointed at the same state file could interleave records and
each accept a nonce the other had accepted.

**Fix:** an exclusive advisory lock on `.<name>.lock` is held for the process
lifetime; a second process fails to start. The in-process mutex serializes
concurrent requests, and the duplicate check plus insert happen under one lock.

**Tests:** `replay_state_excludes_other_processes`,
`concurrent_duplicate_records_accept_exactly_one`,
`test_concurrent_duplicate_nonces_accept_exactly_one`.

### F5. Audit log lacked writer exclusion, overflow handling, and corruption checks

Concurrent writers could interleave sequence numbers; sequence overflow was
unhandled; blank lines and partial writes were not rejected.

**Fix:** exclusive lock for the process lifetime; `checked_add` with a hard
`Overflow` error; blank-line rejection; per-line `flush` + `sync_data` before
return; a short or failed append is truncated back to the previous durable
length and does not advance the in-memory sequence; startup verifies the
complete chain; anchored verification (`--expect-hash`) detects a fully
recomputed rewrite.

**Tests:** `second_writer_cannot_share_the_log`,
`reordered_lines_and_mutated_prev_hash_are_rejected`,
`blank_line_is_corruption_not_whitespace`, `external_anchor_rejects_full_rewrite`,
`unanchored_rewrite_is_detectable_only_by_anchor`,
`test_tampered_audit_log_blocks_proxy_startup`, `test_blank_audit_line_is_rejected`,
`test_audit_check_requires_matching_anchor`.

### F6. Streaming relay had no lifetime, global-capacity, or downstream timeout bound

A slow or stalled stream could hold an upstream connection indefinitely, and an
unbounded number of streams could be opened.

**Fix:** per-stream byte cap, idle-gap timeout, hard lifetime cap, downstream
send timeout, client-cancellation detection, upstream read-error handling, and
a global `max_concurrent_streams` semaphore. Every abort is audited with a
fixed reason and counted in a labeled metric. Streamed connections are never
returned to the pool.

**Tests:** `test_stream_byte_cap_truncates_and_audits`,
`test_stream_idle_timeout_aborts_and_audits`,
`test_stream_lifetime_cap_aborts_and_audits`,
`test_global_stream_limit_rejects_excess_stream`,
`test_client_cancellation_is_audited`, `test_streaming_sse_relay_preserves_chunks_and_type`.

### F7. Unbounded request header block

No handler-level ceiling existed on the total header block.

**Fix:** 64 KiB cap before body read → `431`, outcome `header_too_large`.

**Test:** `test_oversized_header_block_rejected`.

### F8. Request concurrency was unbounded

Expensive work (signature verification, body buffering) could be spawned
without limit.

**Fix:** `max_concurrent_requests` semaphore taken before body read and
verification; excess returns `429`, outcome `concurrency_limit`. Signature
verification runs on `spawn_blocking` so the reactor is not stalled.

**Coverage:** policy validation tests plus the live harness exercises rejection
under load; no dedicated 429 flood test.

### F9. No path allowlist

Any path was forwarded after verification, widening the reachable upstream
surface.

**Fix:** `allowed_paths`, exact match, default `/mcp`; checked before
verification and forwarding.

**Tests:** `path_allowlist_defaults_and_validates`,
`test_blocks_unapproved_path_before_verification`,
`test_explicit_path_allowlist_permits_listed_endpoint`.

### F10. Health and metrics answered any peer

The endpoints exposed the policy digest, upstream URL, and rejection counters
to every client that could reach the listener.

**Fix:** loopback-only by default; other peers receive `404`. Remote access
requires `allow_remote_health_metrics = true`.

**Coverage:** peer gating is enforced by `peer_is_privileged` and the harness
uses loopback; no test asserts the remote `404` path.

### F11. Non-loopback listener was silently allowed

The proxy could be bound to a public interface without warning, while speaking
plain HTTP.

**Fix:** non-loopback listen requires `--allow-remote-listen` and prints an
explicit warning that client traffic is unencrypted and unauthenticated.

**Tests:** `remote_listen_requires_explicit_opt_in`,
`test_remote_listen_requires_explicit_flag`.

### F12. Keypair generation was not atomic

`keygen` could overwrite an existing pair, create files with default
permissions, and report success without checking that the pair was consistent.

**Fix:** refuse existing paths; `create_new` for both files; private file `0600`
on Unix; `sync_all` after write; generate, then read back the seed and public
key and verify they match before printing success; remove both files on
failure; zeroize seed buffers. No automatic overwrite path exists.

**Coverage:** exercised by every harness test through the real binary; no
dedicated permission test.

### F13. Key material lifetime

Seeds were held in ordinary `String`/`Vec` buffers with no zeroization.

**Fix:** `zeroize` on seed strings/vectors in `keygen`, `sign`, and the CLI
read-back path; `EnvelopeKeypair` does not expose seed bytes after
construction. ML-DSA signing keys inside the crate are outside this codebase's
control.

**Residual:** zeroization is best-effort; allocator copies and compiler moves
can leave stale bytes. See N4.

### F14. Hop-by-hop and nominated headers were forwarded; duplicate headers collapsed

Response copying used insertion semantics, which could collapse repeated
`Set-Cookie`, and connection-nominated headers were not stripped.

**Fix:** strip hop-by-hop headers and every header nominated by `Connection`;
drop `Content-Length` and re-frame; append (not insert) response headers so
duplicates survive; default `content-type` only when absent. Request-side
framing headers are never forwarded and the upstream request is built from the
exact buffered body.

**Tests:** `connection_nominated_headers_are_stripped`,
`duplicate_set_cookie_survives_response_copy`,
`nominated_hop_by_hop_response_headers_are_dropped`,
`test_duplicate_set_cookie_headers_are_preserved`.

### F15. Header ambiguity and oversized hex inputs

The verifier could pick one of several duplicate signed headers, and decoded
hex before bounding its length.

**Fix:** each signed header must appear exactly once; version, timestamp, and
nonce are canonicalized and re-rendered; key and signature hex lengths are
checked before decode; content type is bounded; nonce hex must be lowercase.

**Tests:** `malformed_fields_are_rejected`, `wrong_key_and_bad_lengths_are_rejected`,
`test_nonce_case_and_cache_exhaustion`, `test_blocks_wrong_envelope_version`.

### F16. Metrics could distinguish outcomes inaccurately and grow unboundedly

Failures were previously bucketed together, and label sets could drift.

**Fix:** fixed outcome, reason, and abort label arrays with fixed cardinality;
zero-valued series always rendered; replay-state failures separated from
signature failures; no nonce, key, signature, body, or path in any label.

**Tests:** `metrics_render_is_deterministic_and_complete`,
`test_metrics_endpoint_counts_outcomes`.

## Partially fixed

### P1. HTTP/1.1 framing and smuggling at the handler boundary

`hyper` owns HTTP/1.1 parsing. It normalizes `Content-Length` +
`Transfer-Encoding` and rejects duplicate/conflicting `Content-Length` before
the handler runs, so a handler-level validator cannot always observe the raw
shape. The handler validator exists and is unit-tested, but it is defense in
depth, not the primary control.

What is guaranteed structurally: the proxy never forwards client framing
headers (`Content-Length`, `Transfer-Encoding`, `Connection`, nominated
headers); it reads the body under a byte cap and re-frames the exact buffered
bytes for the upstream. A client-side framing discrepancy therefore cannot
desynchronize the upstream connection through this proxy.

**Test:** `test_ambiguous_framing_never_reaches_upstream` asserts the upstream
receives nothing, and raw duplicate-CL is rejected with `400` by the parser.
The test deliberately does not assert a handler 400 for CL+TE, because that
path cannot fire.

**Residual:** any future switch to a different HTTP stack must re-establish
these guarantees. HTTP/2 to the upstream is not implemented.

### P2. Audit fail-closed under write failure

`block()` returns `503` when `audit_fail_closed = true` and a write fails, and
the failure is printed and counted. The policy and code path are in place.

**Why partial:** since 0.4.2, `test_unwritable_audit_sink_fails_closed`
points the audit log at `/dev/full` and proves a live proxy answers `503`
(`audit_fail_closed = true`) or keeps the original rejection and counts the
failure (`false`), with nothing forwarded. That test runs on Linux only;
there is no equivalent fault on Windows or macOS. A failed append whose
rollback also fails now refuses every later write (`AuditError::Unrecoverable`),
covered by the `broken_log_refuses_further_writes` unit test.

### P3. Tamper-evident audit log

The chain detects interior edits, deletions, reorderings, and blank-line
insertion, and the proxy refuses to start on a broken chain. A full rewrite
with recomputed hashes is self-consistent by construction; only an externally
held terminal hash (`audit-check --expect-hash`) detects it.

**Why partial:** the anchor mechanism is implemented and tested, but its value
depends on the operator storing the anchor outside the log file. Without that
operational step, an attacker with write access to the log can rewrite history.

### P4. Key seed at rest

`keygen` writes the 32-byte seed as hex to a file with `0600` on Unix. Windows
ACLs are the operator's responsibility, and there is no OS keystore or HSM
integration.

**Why partial:** file permissions are necessary but not sufficient against an
attacker who already has the operator's account. The seed is not encrypted at
rest. This is documented, not hidden.

### P5. Replay WAL compaction ordering

Compaction writes a `create_new` temporary file and renames it over the state
file. The in-memory nonce set is updated before compaction in the same critical
section.

**Residual:** if compaction fails after the nonce is inserted but before the
rename, the request is rejected with a persistence error while the nonce is
already in memory. This fails closed (a retry is treated as a duplicate), but
the WAL and memory can disagree until the next successful compaction or
restart. No data loss of accepted nonces was observed in tests; the failure
mode is conservative.

### P6. TLS group enforcement scope

New upstream handshakes must negotiate `X25519MLKEM768` when classical fallback
is disabled, and pooled connections are re-checked against the recorded group
before reuse. This observes the proxy's own handshake.

**Why partial:** it is not remote attestation. A malicious upstream that
terminates TLS and proxies elsewhere is outside this check. The guarantee is
"the connection this process uses negotiated the required group," nothing more.

## Not fixed / external review

### N1. `ml-dsa` crate has no independent public audit

Signature verification is delegated to the RustCrypto `ml-dsa` FIPS 204
implementation. Correctness and side-channel behavior of that implementation
were not independently reviewed here. Evaluate an audited backend before
production use where the threat model includes local timing observers.

### N2. Dependency audit (now in CI)

At 0.3.0 neither `cargo audit` nor `cargo fuzz` was run. Since 0.4.0 the CI
`Dependency audit` job runs `cargo audit` on every push to `main` and every
pull request. Coverage-guided fuzzing is still not performed (N3).

### N3. No coverage-guided fuzzing

Property and adversarial integration tests exist, but there is no `cargo-fuzz`
target for the envelope parser, header canonicalization, replay WAL loader, or
audit verifier. The parser surfaces are bounded and unit-tested, but fuzzing
would raise confidence.

### N4. Zeroization is best-effort

`zeroize` clears the buffers it is applied to. Copies made by the allocator,
the operating system, or the crypto crate are outside its control. Full memory
hygiene would require locked pages and a dedicated secret-handling design.

### N5. Incoming listener is plain HTTP and unauthenticated

By design, q-sentinel does not terminate TLS for clients and does not
authenticate client identity. Remote exposure requires an explicit flag and
prints a warning. Deployments beyond loopback need an authenticating TLS
terminator in front; this is an architectural boundary, not a bug fix.

### N6. Policy file is trusted, unsigned input

A loaded policy is immutable at runtime, but the file itself is not signed or
measured. An attacker who can rewrite `policy.toml` before startup controls
enforcement. File permissions and deployment integrity are the operator's
responsibility.

### N7. Upstream TLS and HTTP stack are trusted dependencies

`rustls`, `hyper`, `axum`, and `tokio-rustls` provide transport and parsing.
Their correctness and vulnerability status were not independently reviewed in
this pass.

## Validation performed

Environment: Windows 11, rustc 1.100.1, cargo 1.100.1, q-sentinel 0.3.0.

| Command | Result |
|---|---|
| `cargo fmt --check` | pass (no output) |
| `cargo clippy --all-targets --all-features -- -D warnings` | pass, 0 warnings |
| `cargo test --all-features` | pass: 53 unit + 38 integration, 0 failed |
| `cargo test --release --test adversarial_harness test_measures_proxy_overhead -- --nocapture` | pass; 107.299 ms cold, 6.527 ms fresh TLS, 1.483 ms pooled median, 3.248 ms p95 |
| `cargo test --release --lib crypto::tests::verify_cost_is_measured_not_guessed -- --nocapture` | pass; 234.9 µs/op over 200 ops |
| `cargo build --release` | pass (implicit in the release test builds) |
| `cargo audit` | **not run**: command not installed |
| `cargo fuzz` | **not run**: command not installed |

Not available in this environment: `cargo audit`, `cargo fuzz`, an independent
ML-DSA implementation review, and fault injection for audit write failures.

## Performance impact

Same host, same harness. The 0.2.1 numbers are the ranges recorded in the
previous README across five runs; the 0.3.0 numbers are one run of the same
tests after this pass. Treat the single-run figures as a sanity check, not a
benchmark study.

| Measurement | 0.2.1 (five runs) | 0.3.0 (one run) |
|---|---|---|
| Cold process + PQ TLS, first request | 108–129 ms | 107.3 ms |
| Fresh TLS handshake, warm process | 3.7–20.3 ms | 6.5 ms |
| Pooled round trip, median | 1.4–2.0 ms | 1.48 ms |
| Pooled round trip, p95 | 1.8–23.5 ms | 3.25 ms |
| ML-DSA-65 verify | 233.2–282.2 µs/op | 234.9 µs/op |

Envelope v2 hashes the same body and adds six short header fields to the signed
message; verification cost stayed within the prior range. The hardening added
semaphore lookups, a header-size sum, and replay/WAL ordering on the request
path, none of which moved the pooled median outside the prior range.

## Remaining risk summary

The largest residual risks, ordered by practical impact:

1. A compromised operator account can read the signing seed or edit policy and
   the audit log before startup (P4, N6).
2. The audit chain is only tamper-evident against a full rewrite if an external
   anchor is actually retained (P3).
3. `ml-dsa` and the transport stack are unaudited dependencies (N1, N7).
4. No coverage-guided fuzzing is performed (N3). `cargo audit` runs in CI
   (N2).
5. The incoming listener is plain HTTP; remote deployments rely on an external
   authenticating terminator (N5).

Closed risks are covered by the regression tests named above and re-run on
every `cargo test --all-targets` in CI.

## 0.4.x findings

Each entry names the fix and the test that covers it.

| ID | Severity | Issue | Fix | Test |
|----|----------|-------|-----|------|
| F17 | High (CI) | Verify-timing CI step filter matched zero tests after the crypto split and passed silently | `--exact crypto::sig::tests::…` and require `1 passed` (0.4.1) | CI step itself |
| F18 | Medium | Stream-abort audit write fsynced on the async reactor | `spawn_blocking` in `src/proxy/upstream/stream.rs` (0.4.1) | stream-abort harness tests |
| F19 | Medium | `is_key_allowed` accepted a malformed fingerprint under an open development allowlist (library API only) | validate before revocation/allowlist, `src/policy/eval.rs` (0.4.1) | `malformed_fingerprint_is_never_allowed` |
| F20 | Low | Non-ASCII `Connection` header was skipped, so nominated hop-by-hop headers were forwarded | reject `400 malformed_connection`, `src/proxy/framing.rs` (0.4.1) | `test_unreadable_connection_header_rejected` |
| F21 | Medium | Replay rollover off-by-one: a nonce could be swept at the exact second `now + 2·window` while its timestamp was still fresh, accepting a replay | retain until `now + 2·window + 1`, `src/crypto/replay/mod.rs` (0.4.2) | `nonce_outlives_its_last_fresh_second` (fails without the fix) |
| F22 | Low | System clock before 1970 silently became timestamp `0` in the proxy, replay store and audit log | `unix_now()` returns `Result`; request `503 clock_unavailable`, audit/replay error (0.4.2) | `clock_before_epoch_is_an_error_not_zero` |
| F23 | Low | A failed append whose rollback also failed let later audit/WAL appends chain onto an unknown tail | `broken` flag refuses further writes (0.4.2) | `broken_log_refuses_further_writes`, `broken_wal_refuses_new_nonces` |
| F24 | Low | A body shorter than its `Content-Length` was misreported as `413` oversized | `400 request_framing_rejected reason=incomplete_body` (0.4.2) | `test_truncated_body_is_rejected_as_framing` |

Upgrade note for F21: replay records written by 0.4.1 or earlier carry the old
expiry, one second shorter. They age out within one window of the upgrade.
