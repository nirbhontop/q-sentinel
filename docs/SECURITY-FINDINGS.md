# Security findings ledger

One row per finding. **Proof** names the code that enforces the fix and the
test that fails if it regresses. Harness tests live in
`tests/adversarial_harness/<module>.rs`; unit tests sit beside the code.

Status values:

- **Fixed:** closed and covered by a test.
- **Partial:** the exploit path is closed, but a stated residual remains.
- **Open:** not fixed in this codebase; needs external work.

Severities for F1–F16 and P/N were assigned when this ledger was consolidated
(0.4.3). The 0.3.0 pass recorded none. F35–F45 were fixed in 0.5.0.

## Fixed

| ID | Sev | Status | Finding | Proof (code / test) |
|---|---|---|---|---|
| F1 | High | Fixed | Signature did not bind method, path, query, content type (v1) | `crypto/envelope.rs` / `forged_identity::test_blocks_method_substitution`, `test_blocks_path_query_and_content_type_substitution`, `test_blocks_wrong_envelope_version` |
| F2 | High | Fixed | Ambiguous upstream send was retried | `proxy/handler.rs` / `transport::test_ambiguous_send_is_not_retried` |
| F3 | High | Fixed | Nonce acknowledged before it was durable | `crypto/replay/mod.rs` / `replay::test_replay_state_survives_restart`, `replay::tests::persistent_concurrent_records_are_all_durable_and_unique` |
| F4 | Med | Fixed | No cross-process lock on replay state | `crypto/replay/wal.rs` / `replay::tests::replay_state_excludes_other_processes`, `replay::test_concurrent_duplicate_nonces_accept_exactly_one` |
| F5 | Med | Fixed | Audit log had no writer lock, overflow check or corruption check | `audit.rs` / `audit_fail_closed::test_tampered_audit_log_blocks_proxy_startup`, `test_blank_audit_line_is_rejected`, `test_audit_check_requires_matching_anchor` |
| F6 | Med | Fixed | Stream relay had no lifetime, global or slow-client bound | `proxy/upstream/stream.rs` / `transport::test_stream_byte_cap_truncates_and_audits`, `test_stream_idle_timeout_aborts_and_audits`, `test_stream_lifetime_cap_aborts_and_audits`, `test_global_stream_limit_rejects_excess_stream`, `test_client_cancellation_is_audited` |
| F7 | Low | Fixed | Unbounded request header block | `proxy/handler.rs` (64 KiB) / `framing_bounds::test_oversized_header_block_rejected` |
| F8 | Med | Fixed | Unbounded request concurrency | `proxy/handler.rs` semaphore / `transport::test_concurrency_limit_returns_429` |
| F9 | Med | Fixed | Any path was forwarded | `policy/validate.rs`, `proxy/handler.rs` / `policy_bypass::test_blocks_unapproved_path_before_verification`, `test_explicit_path_allowlist_permits_listed_endpoint` |
| F11 | Med | Fixed | Non-loopback listener allowed silently | `proxy/mod.rs::validate_listen` / `proxy::tests::remote_listen_requires_explicit_opt_in`, `framing_bounds::test_remote_listen_requires_explicit_flag` |
| F14 | Med | Fixed | Hop-by-hop and `Connection`-nominated headers forwarded; duplicate `Set-Cookie` collapsed | `proxy/framing.rs` / `framing::tests::connection_nominated_headers_are_stripped`, `nominated_hop_by_hop_response_headers_are_dropped`, `transport::test_duplicate_set_cookie_headers_are_preserved` |
| F15 | Med | Fixed | Duplicate signed headers accepted; hex decoded before its length was checked | `proxy/enforce.rs` / `crypto::envelope::tests::malformed_fields_are_rejected`, `crypto::sig::tests::wrong_key_and_bad_lengths_are_rejected`, `replay::test_nonce_case_and_cache_exhaustion` |
| F16 | Low | Fixed | Metric labels were unbounded or inaccurate | `proxy/state.rs` / `metrics_render_is_deterministic_and_complete`, `transport::test_metrics_endpoint_counts_outcomes` |
| F17 | High | Fixed | CI timing step matched zero tests and passed | `.github/workflows/ci.yml` (`--exact …`, requires `1 passed`) / the CI step itself |
| F18 | Med | Fixed | Stream-abort audit fsync ran on the async reactor | `proxy/upstream/stream.rs` (`spawn_blocking`) / `transport::test_stream_*_audits` |
| F19 | Med | Fixed | Malformed fingerprint allowed under an open dev allowlist (library API) | `policy/eval.rs` / `policy::tests::malformed_fingerprint_is_never_allowed` |
| F20 | Low | Fixed | Unreadable `Connection` header skipped, so the headers it named were forwarded | `proxy/framing.rs` / `framing_bounds::test_unreadable_connection_header_rejected` |
| F21 | Med | Fixed | Replay rollover off-by-one: nonce could be swept at `now + 2·window` while still fresh | `crypto/replay/mod.rs` (`+ 1`) / `replay::tests::nonce_outlives_its_last_fresh_second` (fails without the fix), `replay::test_replay_after_retention_rollover_is_rejected` |
| F22 | Low | Fixed | Clock before 1970 became timestamp `0` | `crypto/mod.rs::unix_now` → `Result` / `crypto::tests::clock_before_epoch_is_an_error_not_zero` |
| F23 | Low | Fixed | A failed append whose rollback also failed let later writes chain onto an unknown tail | `audit.rs`, `crypto/replay/mod.rs` (`broken`) / `audit::tests::broken_log_refuses_further_writes`, `replay::tests::broken_wal_refuses_new_nonces` |
| F24 | Low | Fixed | Truncated body reported as `413` | `proxy/handler.rs` (`incomplete_body`) / `framing_bounds::test_truncated_body_is_rejected_as_framing` |
| F25 | Med | Fixed | Client-controlled audit `detail` (JSON-RPC method, path, header name) unbounded: up to `max_body_bytes` (≤ 64 MiB) fsynced per rejection and echoed in the response | `audit.rs::cap_detail` (1 KiB), `proxy/handler.rs::block` / `audit::tests::oversized_detail_is_capped_and_verifies`, `policy_bypass::test_oversized_denied_method_is_capped_in_audit` |
| F26 | Low | Fixed | Startup readers buffered state-file lines of any length; replay load held every live record before checking the cap | `bounded_io.rs`, `crypto/replay/load.rs` / `bounded_io::tests::*`, `audit::tests::oversized_audit_line_fails_closed`, `replay::tests::oversized_replay_record_fails_closed`, `oversized_replay_state_on_load_fails_closed` |
| F28 | Low | Fixed | Replay WAL startup read the whole file into memory to check its last byte, and silently truncated an unterminated tail of any length | `crypto/replay/wal.rs::drop_incomplete_trailing_record` reads at most one record; a longer fragment is refused / `replay::test_torn_replay_wal_across_restart` (fails on the old code), `replay::tests::overlong_unterminated_tail_fails_closed_without_truncating`, `lone_torn_record_truncates_to_empty` |
| F29 | Low | Fixed | Metrics indexed label arrays by enum discriminant with no check, so a variant added without a label would panic on the request path | `proxy/state.rs` compile-time `const _: () = assert!(…)` / build itself |
| F30 | Test | Fixed | No test for the `client_send_timeout` stream abort claimed in README | / `transport::test_slow_client_send_timeout_aborts_and_audits` |
| F32 | Test | Fixed | Mutation testing: removing the canonical-timestamp check failed no test | / `forged_identity::test_blocks_noncanonical_timestamp_spelling` (fails with the check removed) |
| F33 | Test | Fixed | No test for `/healthz`/`/metrics` gating from a non-loopback peer, or for `keygen` file modes | / `transport::test_health_and_metrics_hidden_from_non_loopback_peer` (fails with gating removed), `forged_identity::test_keygen_file_modes_and_no_overwrite` (Unix) |
| F34 | Low | Fixed | No compiler guard kept `src/` free of `unsafe` | `#![forbid(unsafe_code)]` in `lib.rs`, `main.rs` / compiler |
| F35 | High | Fixed | JSON-RPC parser discrepancy: `serde_json` keeps the last of duplicate keys, so `{"method":"admin/reset","method":"tools/list"}` (or `"meth\u006fd"`, or a duplicate `params.name`) was authorized as one request while a first-wins upstream could run another | `src/jsonrpc.rs` `parse_request` rejects duplicate keys at every depth, after escape decoding / `jsonrpc::tests::duplicate_keys_are_rejected_at_every_depth` (asserts serde_json alone is last-wins), `secure_mode::test_duplicate_key_smuggling_is_blocked`; mutation M25 (lenient parse) killed by both |
| F36 | Med | Fixed | Other parse ambiguities reached authorization: any `jsonrpc` value, unknown top-level members, non-scalar `id`, scalar `params`, any media type or charset, and a second `Content-Type` header (every value is forwarded) | `src/jsonrpc.rs`, `proxy/handler.rs` (exactly one `application/json`, optional `charset=utf-8`, else `415`) / `jsonrpc::tests::ambiguous_envelopes_are_rejected`, `secure_mode::test_only_one_json_content_type_is_forwarded`; M29, M30 killed |
| F37 | High | Fixed | No per-key or per-tool authorization: every trusted key could call every allowed method and any tool | `policy/eval.rs` `authorize`, `[[identity]]` tables (methods narrow the global list; `tools/call` default-deny per tool in secure mode) / `policy::tests::identity_lists_narrow_methods_and_tools`, `tools_are_default_deny_in_secure_mode`, `secure_mode::test_secure_mode_per_identity_and_per_tool_authorization`; M27, M28 killed |
| F38 | High | Fixed | Development mode was the default: a policy without `deployment_mode` trusted any non-revoked key, kept replay state in memory only, and could disable signatures (was N9) | `policy/defaults.rs` (`Secure`), `validate.rs` `validate_secure_mode`: `require_ml_dsa`, a trusted key, `replay_state_path`, no classical fallback, `audit_fail_closed` are mandatory / `policy::tests::omitted_deployment_mode_is_secure_and_fails_closed`, `secure_mode_refuses_every_weakening`, `secure_mode::test_default_mode_is_secure_and_refuses_weak_startup`; M26, M31 killed |
| F39 | Med | Fixed | Identity and tool configuration errors (duplicate names or keys, a method outside the global list, unknown table keys, empty or control-character names) would have been silent | `policy/validate.rs` `validate_identities`, `normalize_names` / `policy::tests::identity_config_errors_fail_startup` |
| F40 | Low | Fixed | Secure mode loaded a policy file writable by group or others (Unix) | `policy/mod.rs` `check_not_writable_by_others` / `policy::tests::secure_policy_writable_by_others_is_refused` (Unix only) |
| F41 | Med | Fixed | Clock jump: a sweep at a forward-jumped clock forgot every nonce, and once the clock came back their signed requests were fresh again and replayable, in the same process or after a restart (was N8) | `replay/mod.rs` high-water mark (largest clock reading used; a timestamp older than `high_water - window` is stale), persisted as the first WAL line and recovered from each record's `accepted_at_unix`; `timestamp_out_of_window` detail adds `clock_behind_secs` / `replay::tests::forward_clock_jump_cannot_reopen_pruned_nonces`, `high_water_line_survives_a_restart_that_dropped_every_record`, `clock_behind_reports_rollback_beyond_the_window`; M32-M34 killed |
| F42 | Med | Fixed | Raising `replay_window_secs` across a restart kept each nonce only until the expiry computed under the old window, while its signed timestamp stayed fresh under the new one: replay accepted | `replay/load.rs` `expiry_for_window` recomputes expiry from the persisted signed timestamp (`timestamp_unix`); records from 0.4.3 get `stored + window` / `replay::tests::window_increase_across_restart_keeps_nonce_while_timestamp_is_fresh`, `legacy_record_gains_the_new_window_on_load`; M35, M36 killed |
| F43 | Low | Fixed | WAL records accepted unknown fields | `#[serde(deny_unknown_fields)]` on records and the high-water line / `replay::tests::unknown_fields_in_replay_state_fail_closed` |
| F44 | Med | Fixed (Unix) | Durability: replay compaction renamed the new file into place without syncing the directory, so after a power failure the old name could return and nonces appended and fsynced after the compaction were lost. A new audit log had the same gap | `src/durable.rs` `sync_parent_dir`, called after the WAL rename and when an audit log is created / `durable::tests::syncs_an_existing_parent_and_fails_closed_on_a_missing_one`. The test runs the path; it cannot simulate power loss. On Windows the sync is a no-op (N11) |
| F45 | Med | Fixed | No coverage-guided fuzzing (was N3) | `fuzz/` (cargo-fuzz): `jsonrpc_authorize`, `envelope`, `replay_wal`, `audit_verify`, each with a property oracle; CI `fuzz` job runs each 60 s / with the F35 fix reverted, `jsonrpc_authorize` reports "accepted a body with duplicate keys" within 120 s from seeds that hold no duplicate |
| F31 | Test | Fixed | No live test for keys or signatures sized for other ML-DSA parameter sets, or for a 0-byte body | / `forged_identity::test_blocks_other_ml_dsa_parameter_set_sizes`, `framing_bounds::test_zero_byte_body_is_rejected` |
| F27 | Test | Fixed | Downgrade test had no positive control, so a broken classical TLS path would also pass it | / `downgrade::test_classical_upstream_needs_explicit_policy_opt_in` |

## Partial

| ID | Sev | Status | Finding | Proof / residual |
|---|---|---|---|---|
| P1 | Med | Partial | HTTP/1.1 framing is parsed by hyper before the handler | Client framing headers are never forwarded and the body is re-framed: `framing_bounds::test_ambiguous_framing_never_reaches_upstream`. Residual: a different HTTP stack must re-establish this. |
| P2 | Med | Partial | Audit fail-closed under write failure | `audit_fail_closed::test_unwritable_audit_sink_fails_closed` (`/dev/full`). Residual: **Linux only**; no equivalent fault on Windows or macOS. |
| P3 | Med | Partial | Audit chain is tamper-evident, not tamper-proof | Rewrite detected only with an external anchor: `test_audit_check_requires_matching_anchor`. Residual: the operator must store the anchor. |
| P4 | Med | Partial | Seed at rest is a hex file | `0600` on Unix only; no keystore or HSM. |
| P5 | Low | Partial | WAL compaction failure after an in-memory insert | Fails closed (the nonce stays burned); WAL and memory may differ until the next compaction or restart. No dedicated fault test. |
| P6 | Low | Partial | TLS group check is local | Covers the proxy's own handshake only: `downgrade::*`. Not remote attestation. |
| F10 | Low | Partial | `/healthz` and `/metrics` were open to any peer | Gated by `proxy/mod.rs::peer_is_privileged`. Residual: no test drives a non-loopback peer. |
| F12 | Low | Partial | `keygen` could overwrite keys or skip consistency checks | `create_new`, `0600`, read-back check in `main.rs`; exercised by every harness `run_keygen`. Residual: no file-permission test. |
| F13 | Low | Partial | Seed buffers not zeroized | `zeroize` in `crypto/sig.rs`, `main.rs`. Residual: best effort (N4). |

## Open

| ID | Sev | Status | Finding | Needed |
|---|---|---|---|---|
| N1 | High | Open | `ml-dsa` (RustCrypto FIPS 204) has no independent audit | External review or an audited backend |
| N4 | Low | Open | Zeroization cannot reach allocator or crate copies | Locked pages / a secret-handling design |
| N5 | Med | Open (by design) | Listener is plain HTTP and does not authenticate clients | An authenticating TLS terminator in front |
| N6 | Med | Open (by design) | Policy file is trusted, unsigned input. Secure mode refuses a group/other-writable file on Unix (F40); Windows ACLs and the file owner are not checked | Deployment integrity; policy signing |
| N7 | Med | Open | `rustls`, `aws-lc-rs`, `hyper`, `axum` are not reviewed here | Dependency review; `cargo audit` runs in CI |
| N10 | Med | Open | The envelope binds no audience. A key trusted by two proxies can have a request captured at one replayed at the other inside the window, because each proxy has its own replay state | An audience field (policy `audience`, signed) in envelope v3; changes the wire format and every client |
| N11 | Low | Open | Windows: no directory sync after rename (F44), and no ACL check on the policy (N6) or key files | Win32 `FlushFileBuffers` on a directory handle and ACL checks; not reachable from `#![forbid(unsafe_code)]` without a new dependency |
| N12 | Low | Open | Header canonicalization in `proxy/enforce.rs` (`verify_envelope`) is not fuzzed directly; only the canonical message it feeds is | A target over `HeaderMap` input |

N2 (no dependency audit) is closed: the CI `Dependency audit` job runs
`cargo audit` on every push and pull request.

## Upgrade notes

- F41/F42 (state format): replay WAL records now carry `timestamp_unix` and
  `accepted_at_unix`, and a compacted file starts with
  `{"high_water_unix":N}`. 0.4.3 records still load. A 0.4.3 binary refuses
  the new file at startup (fail closed); to downgrade, move the file aside
  and wait one replay window before starting the old binary.
- F41 (operational): after the clock goes back more than one window, every
  request is `403 timestamp_out_of_window` with `clock_behind_secs=N` until
  the clock passes the high-water mark again. Fix the clock; do not delete
  the replay file to "recover", because that reopens the replay gap.
- F38 (breaking): a policy without `deployment_mode` is now secure mode. It
  fails to start unless it has `require_ml_dsa = true`, a trusted key,
  `replay_state_path`, `allow_classical_fallback = false` and
  `audit_fail_closed = true`. To keep the old behavior for local testing,
  write `deployment_mode = "development"`.
- F37 (breaking in secure mode): `tools/call` is denied unless the tool is in
  the signer's `[[identity]] allowed_tools` or the global `allowed_tools`.
- F35/F36 (breaking for non-conforming clients): bodies with duplicate keys,
  extra top-level members, `jsonrpc` other than `"2.0"`, or a non-JSON
  `Content-Type` are rejected.

- F21: replay records written by 0.4.1 or earlier carry an expiry one second
  shorter. They age out within one window.
- F25: audit entries from before 0.4.3 may hold uncapped details. A line over
  64 KiB now fails startup closed. Archive such a log and start a new one.
