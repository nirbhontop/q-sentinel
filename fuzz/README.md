# Fuzz targets

Coverage-guided fuzzing with `cargo-fuzz` (libFuzzer). A separate crate and
workspace, so the main crate's builds and gates never compile it.

| Target | Input | Property checked, beyond "no panic" |
|---|---|---|
| `jsonrpc_authorize` | request body | A body the strict parser accepts reads the same `method` and `params.name` under plain last-wins `serde_json` (no parser discrepancy). A permitted request uses a method in the identity's list, and a permitted `tools/call` names a listed tool. |
| `envelope` | timestamp + NUL-separated header fields + body | An accepted context gives the domain tag plus exactly seven length-prefixed fields. The timestamp and body-digest fields are the inputs' encodings, and canonicalization is idempotent. |
| `replay_wal` | replay state file | An accepted file loads at most `max_entries` nonces. The file rewritten at startup is accepted again with the same nonces (fewer only if one expired as the clock moved). The high-water mark does not go down and covers the clock reading taken before each open. |
| `audit_verify` | audit log | A log `verify_chain` accepts can be opened and appended to, and then verifies with exactly one more entry. A rejected non-empty log is refused at open. |

```
cargo install cargo-fuzz
cargo +nightly fuzz run <target> corpus/<target> seeds/<target> -- -max_total_time=60
```

`seeds/` is committed. The audit and replay seeds were written by the library
itself, because random bytes almost never form a valid hash chain. `corpus/`
and `artifacts/` are git-ignored.

On Windows (MSVC), the ASan runtime must be on `PATH`, for example
`...\VC\Tools\MSVC\<version>\bin\Hostx64\x64`. Without it the target exits
with `STATUS_DLL_NOT_FOUND`. `--sanitizer none` does not link on MSVC.
