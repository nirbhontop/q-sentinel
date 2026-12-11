# Contributing

## Ground rules

- Security decisions stay in deterministic Rust code, never in prompts or models.
- Every reported outcome must trace to an executed check.
- Classical suites are negotiation identifiers only; never execute them.
- Keep changes small, tested and documented.

## Development

```bash
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
python -m pytest
```

## Pull requests

Include:

- a short description of the behavior change;
- tests covering the new path;
- any policy or corpus changes with rationale;
- confirmation that `cargo test` and `pytest` pass.

## Reporting bugs

Attach a reproducible scenario or test. Claims without executable evidence are
classified INCONCLUSIVE.
