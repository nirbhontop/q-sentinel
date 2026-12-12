# q-sentinel

`q-sentinel` is a local enforcing proxy and ML-DSA-65 envelope verifier for MCP
JSON-RPC traffic. It sits between an MCP client and an upstream MCP server,
loads a policy document once at startup, and drops any request that tries to
weaken that policy or that fails cryptographic verification.

## Threat model

An LLM does not craft TLS `ClientHello` packets, but a prompt injection or
poisoned tool description can coerce an agent orchestrator into switching the
upstream URL to a classical endpoint, stripping signature headers, or passing
downgrade flags. `q-sentinel` is the policy enforcement point for that traffic:

- Policy is loaded once from `policy.toml` into private, read-only fields.
  No header, JSON-RPC field, or upstream response can mutate it.
- `X-Allow-Classical`, `X-Skip-Verify`, and any `X-QSentinel-Override-*` header
  are rejected before verification or forwarding.
- With `require_ml_dsa = true`, every POST must carry a valid detached
  ML-DSA-65 signature over the exact request bytes, timestamp, and nonce.
- Revoked key fingerprints and replayed nonces are rejected.
- With `allow_classical_fallback = false`, the TLS connection to the upstream
  must negotiate `X25519MLKEM768` (TLS 1.3). If it does not, the connection is
  closed before a single HTTP byte is sent.
- Every rejection is appended to a SHA3-256 hash-chained JSONL audit log.

`q-sentinel` protects traffic that flows through it. It does not attest the
remote server beyond TLS, and it does not stop an agent that bypasses the proxy
and talks to the upstream directly. Deploy it as the only upstream the client
is configured to use.

## Architecture

```
src/
  policy.rs   strict TOML load, validation, override-header detection
  crypto.rs   ML-DSA-65 keygen/sign/verify, envelope binding, replay guard
  audit.rs    hash-chained JSONL writer and chain verifier
  proxy.rs    axum server, TLS group enforcement, upstream forwarding
  main.rs     keygen / proxy / sign / audit-check CLI
tests/
  adversarial_harness.rs   live TLS mock upstream + proxy socket tests
```

Signed message:

```
"q-sentinel-envelope-v1\n"
|| decimal(timestamp) || "\n"
|| lowercase-hex(nonce) || "\n"
|| SHA3-256(body)
```

Required headers:

```
X-QSentinel-Sig        hex ML-DSA-65 signature
X-QSentinel-PubKey     hex ML-DSA-65 verifying key
X-QSentinel-Timestamp  Unix seconds
X-QSentinel-Nonce      16 random bytes, hex
```

Policy (`policy.example.toml`):

```toml
schema_version = 1
allow_classical_fallback = false
require_ml_dsa = true
replay_window_secs = 300
revoked_key_sha3 = []
# upstream_ca_pem = "certs/private-ca.pem"
```

`revoked_key_sha3` entries are the SHA3-256 fingerprints printed by `keygen`.
`upstream_ca_pem` optionally adds a private CA bundle to the Mozilla roots.

## Build and test

Rust 1.85+.

```sh
cargo build --release
cargo test
cargo test --release
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

`cargo test` runs 20 unit tests and 8 integration tests. The integration suite
generates a private CA, starts a real rustls TLS mock upstream, runs the real
`q-sentinel` binary on an ephemeral port, and drives it over TCP. It covers:

- `test_valid_pqc_and_ml_dsa_passes`
- `test_blocks_classical_tls_downgrade`
- `test_blocks_prompt_injected_header_override`
- `test_blocks_tampered_jsonrpc_payload`
- `test_blocks_replay_attack`
- `test_blocks_revoked_key`
- `test_sign_command_emits_verifiable_headers`
- `test_measures_proxy_overhead`

## Usage

```sh
# 1. Generate an ML-DSA-65 keypair.
q-sentinel keygen --out-dir ./keys

# 2. Copy and review the policy.
cp policy.example.toml policy.toml

# 3. Start the proxy in front of a remote MCP server.
q-sentinel proxy \
  --policy ./policy.toml \
  --listen 127.0.0.1:8443 \
  --upstream https://mcp.example.com \
  --audit-log ./audit.jsonl
```

Sign a request body and send it:

```sh
q-sentinel sign --privkey ./keys/agent.priv --file request.json

# The command prints the four X-QSentinel-* headers. Attach them verbatim:
curl -s http://127.0.0.1:8443/mcp \
  -H "content-type: application/json" \
  -H "X-QSentinel-Sig: ..." \
  -H "X-QSentinel-PubKey: ..." \
  -H "X-QSentinel-Timestamp: ..." \
  -H "X-QSentinel-Nonce: ..." \
  --data-binary @request.json
```

Point a Streamable HTTP MCP client at `http://127.0.0.1:8443/mcp` and have it
attach those headers to each request. `q-sentinel` is an HTTP proxy, not a
stdio-to-HTTP bridge.

Health check: `GET /healthz` prints the policy digest and enforcement flags.
Only `POST` is proxied; all other methods return 405.

## Audit log

```sh
q-sentinel audit-check --log ./audit.jsonl
```

Each line is `{seq, ts_unix, event, detail, prev_hash, hash}` where

```
hash = SHA3-256(prev_hash_bytes || seq_le || ts_le || event || 0x1f || detail)
```

Editing, deleting, or reordering an entry breaks verification. The proxy
refuses to start if it is pointed at a broken chain.

## Measured latency

Measured on this machine, not illustrative:

- CPU: Intel Core i7-13650HX
- OS: Windows 11, rustc 1.100.1
- Build: `--release`

| Measurement | Result |
| --- | --- |
| Proxy round trip, signed request, fresh TLS 1.3 upstream connection (`test_measures_proxy_overhead`, 100 sequential requests) | median 4.9 ms, p95 21.7 ms, max 33.4 ms |
| ML-DSA-65 verification (`crypto::tests::verify_cost_is_measured_not_guessed`, 200 ops) | 238.8 µs/op |

Reproduce:

```sh
cargo test --release --test adversarial_harness test_measures_proxy_overhead -- --nocapture
cargo test --release --lib crypto::tests::verify_cost_is_measured_not_guessed -- --nocapture
```

The round trip includes a new TLS handshake to the upstream on every request
and client-side request signing outside the timed section. Numbers will vary by
CPU and loopback stack.

## Security assumptions and limits

- The policy file is trusted input. Its directory permissions are the
  operator's responsibility; a tampered policy is still loaded at startup.
- `keygen` writes the 32-byte seed as hex. Unix permissions are set to `0600`;
  on Windows, file ACLs must be set by the operator.
- The replay cache is in memory and resets on restart. Timestamp freshness
  still limits nonce reuse to the replay window.
- The TLS group check observes the proxy's own upstream handshake. It is not
  remote attestation.
- Bodies are capped at 2 MiB. Streaming/SSE responses are not supported.
- The `ml-dsa` crate is the RustCrypto FIPS 204 implementation and has not
  received an independent public audit; evaluate an audited backend before
  production deployment.

## License

MIT.
