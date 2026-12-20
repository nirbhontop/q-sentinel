# q-sentinel threat model

Version: 0.4.3 (envelope v2). This document states what q-sentinel defends
against, what it assumes, and what it does not cover.

## 1. What q-sentinel is

A local HTTP proxy between one MCP client and one upstream MCP server. It
loads an immutable policy at startup, verifies a detached ML-DSA-65 signature
over a request-binding envelope, enforces replay protection and transport
policy, relays responses under resource limits, and writes a hash-chained audit
log of rejections.

It is **not** a TLS terminator for clients, an authenticator of client identity,
an HTTP/2 or HTTP/3 proxy, a sandbox, a remote attestation system, or a
replacement for upstream authorization.

## 2. Assets

| Asset | Why it matters |
|---|---|
| ML-DSA-65 private seed (`agent.priv`) | Anyone holding it can sign requests the proxy accepts |
| Policy file (`policy.toml`) | Controls allowlists, revocation, limits, and whether enforcement is on |
| Replay state (`replay.jsonl`, lock) | Prevents re-execution of signed requests across restarts |
| Audit log and anchor | Evidence of blocked and aborted traffic |
| Upstream MCP server and its tools | Executes side effects requested by MCP calls |
| Request/response bodies | May contain tool arguments, results, or secrets |
| Concurrency and connection capacity | Shared finite resources; exhaustion is denial of service |

## 3. Trust boundaries

```
[ MCP client / agent orchestrator ]
        |  plain HTTP (loopback by default)
        v
[ q-sentinel ] -- TLS 1.3, X25519MLKEM768 --> [ upstream MCP server ]
   |         |
   |         +--> audit.jsonl, replay.jsonl (local files)
   +--> policy.toml, agent.priv (local files, trusted input)
```

- The **client side** is untrusted traffic. It may be driven by a prompt
  injection or a compromised agent process. All request fields are checked.
- The **policy and keys** are trusted input loaded at startup. An attacker who
  controls them has already won; their integrity is an operator concern.
- The **upstream server** is semi-trusted. TLS authenticates the endpoint, and
  the group check constrains the handshake, but the server's behavior after the
  handshake is not attested.
- **Local files** (audit, replay) are trusted to the extent the host is. The
  audit log is tamper-evident, not tamper-proof.

## 4. Adversaries

### A1. Prompt-injected or compromised MCP client

Capabilities: full control of method, path, query, headers, body, timing, and
connection behavior toward the proxy; can replay captured requests; can open
many connections or streams; can stall.

Goals: bypass signature verification, re-target a signed request, replay a
signed request, reach an unintended path, exhaust resources, or exfiltrate data
through error messages.

Controls: method restriction, path allowlist, envelope v2 binding, exact single
headers, canonicalization, timestamp window, nonce replay store, per-request
and per-stream limits, fixed-shape error bodies.

### A2. Network attacker between client and proxy

Capabilities: observe and modify plain-HTTP traffic when the listener is not
loopback.

Goals: read or alter requests.

Controls: **none from q-sentinel on this segment.** The listener is plain HTTP.
The signature prevents undetected modification of signed fields, but it does
not provide confidentiality, and unsigned setters (for example, non-signed
headers) can be observed. Remote deployment requires an external TLS
terminator; this is documented and warned about at startup.

### A3. Network attacker between proxy and upstream

Capabilities: intercept, modify, or downgrade the upstream connection.

Goals: read traffic, force a classical key exchange, impersonate the upstream.

Controls: TLS 1.3 only; certificate validation against Mozilla roots plus an
optional operator CA; `X25519MLKEM768` required unless classical fallback is
explicitly enabled; pooled connections tagged with the negotiated group and
re-checked before reuse; no HTTP bytes are written before the group check.

### A4. Malicious or compromised upstream

Capabilities: return arbitrary headers, bodies, streams, redirects, or stall.

Goals: smuggle headers to the client, exhaust memory or connections, hold the
proxy open, or induce unsafe response handling.

Controls: response header filtering (hop-by-hop and `Connection`-nominated
headers dropped, `Content-Length` dropped and re-framed), duplicate
`Set-Cookie` preserved, buffered response cap, stream byte/lifetime/idle/send
limits, no pooling of partially consumed streams.

### A5. Local attacker with file access

Capabilities: read or modify policy, keys, replay state, or audit log; attempt
to run a second proxy process.

Goals: sign requests, disable enforcement, erase evidence, or race replay state.

Controls: `0600` key file on Unix (Windows ACLs are the operator's job);
exclusive locks on audit and replay state so a second process fails; replay
records fsynced before acceptance; audit chain detects interior edits; external
anchor detects a full rewrite. **Not controlled:** an attacker who can read the
seed or rewrite policy/audit and the anchor.

### A6. Resource-exhaustion attacker

Capabilities: many concurrent requests, oversized headers or bodies, slow
streams, many streams, slow reads.

Goals: deny service to legitimate clients or starve upstream connections.

Controls: `max_concurrent_requests`, `max_concurrent_streams`, 64 KiB header
cap, `max_body_bytes` precheck and streamed cap, `max_stream_bytes`,
`stream_chunk_timeout_secs`, `max_stream_duration_secs`, downstream send
timeout, connect and total request timeouts, bounded idle pool, bounded replay
cache that refuses rather than evicts.

## 5. Key threats and dispositions

| Threat | Disposition |
|---|---|
| Re-target a signed request to another method/path/query/content type | Blocked by envelope v2 |
| Replay a captured signed request | Blocked by nonce store inside the window; durable across restarts when configured |
| Strip or duplicate signature headers | Blocked: required exactly once, length-bounded, canonicalized |
| Present a valid signature from a revoked/unknown key | Blocked by fingerprint revocation and allowlist |
| Downgrade upstream TLS to a classical group | Blocked before any HTTP byte |
| Execute a JSON-RPC side effect twice after a send failure | Blocked by no-retry ambiguity handling |
| Smuggle a request via CL/TE disagreement | Parser rejects or normalizes; framing headers are never forwarded; body is re-framed |
| Hold a stream open forever | Blocked by idle, lifetime, byte, send, and global stream limits |
| Exhaust memory with a huge body or response | Blocked by body and stream caps |
| Race replay state across processes | Blocked by exclusive state lock |
| Interleave audit writers | Blocked by exclusive audit lock |
| Edit or delete audit entries | Detected by chain verification at startup and `audit-check` |
| Rewrite the whole audit log | Detected only with an external `--expect-hash` anchor |
| Read traffic on the client side when exposed remotely | **Not mitigated**; requires external TLS |
| Steal the seed from disk | **Not mitigated** beyond file permissions; no keystore/HSM |
| Compromise the `ml-dsa` or TLS implementation | **Out of scope**; dependency review required |

## 6. Assumptions

- The host, operator account, and policy/key files are not already compromised.
- The system clock is roughly correct; a large skew rejects requests rather than
  accepting them. A clock before the Unix epoch is an error everywhere (request
  `503 clock_unavailable`, audit write refused, replay state fails to load),
  never a silent `0`. The replay guard keeps a persisted high-water mark (the
  largest clock reading it used), so a forward jump followed by a correction
  cannot make a forgotten nonce's timestamp fresh again; while the clock is
  behind the mark by more than a window every request is refused
  (`clock_behind_secs`). A clock that is consistently wrong is not detected.
- The upstream server is reachable and speaks HTTPS with a certificate the
  configured roots trust.
- `ml-dsa` implements FIPS 204 correctly and verification is safe against the
  timing adversaries in scope. This has not been independently audited.
- The client signs the method, path, query, and content type it actually sends.
- An external anchor, if used, is stored where the audit-log attacker cannot
  modify it.

## 6a. Primitive responsibilities

Each primitive comes from one crate and is used for one job. Nothing here is
implemented in this crate itself.

| Job | Primitive | Crate | Code |
|-----|-----------|-------|------|
| Request signature | ML-DSA-65 (FIPS 204), detached, empty context string | `ml-dsa` 0.1 | `src/crypto/sig.rs` |
| Signed-message framing | domain tag `q-sentinel-envelope-v2\n` + u32 length-prefixed fields | this crate | `src/crypto/envelope.rs` |
| Body digest, key fingerprint, audit chain, policy digest | SHA3-256 | `sha3` 0.10 | `src/crypto/keys.rs`, `src/audit.rs`, `src/policy/mod.rs` |
| Fingerprint and audit-hash comparison | `subtle::ConstantTimeEq` (not timing-tested; the compared values are public) | `subtle` 2 | `src/policy/eval.rs`, `src/audit.rs` |
| Nonce generation | OS CSPRNG | `rand` 0.8 (`OsRng`) | `src/crypto/mod.rs` |
| Upstream transport | TLS 1.3 only, hybrid `X25519MLKEM768` key exchange | `rustls` 0.23 with the `aws-lc-rs` provider | `src/proxy/upstream/tls.rs` |
| Seed wiping | best-effort zeroization | `zeroize` 1 | `src/crypto/sig.rs`, `src/main.rs` |

The negotiated TLS group is checked after the handshake and before any HTTP
byte is written. ML-KEM is used **only** inside that TLS handshake.

Non-goals for the crypto layer:

- No application-layer encryption or KEM. The empty `src/crypto/kem.rs`
  placeholder was removed in 0.4.2; there is no ML-KEM code in this crate.
- No key storage, rotation service, keystore or HSM. The seed is a hex file
  protected by file permissions only. Rotation means generating a new key,
  allowlisting its fingerprint and revoking the old one.
- No signing of responses. Upstream responses are authenticated by TLS only.
- No independent audit of `ml-dsa` or `aws-lc-rs` has been performed for this
  project.

## 7. Non-Goals (Out of scope)

- Confidentiality of client-to-proxy traffic; q-sentinel does not terminate TLS.
- Client authentication at the transport layer. Clients are identified only
  by the ML-DSA-65 key that signs each request.
- Authorization of tool arguments and resource URIs. Methods and the
  `tools/call` tool name are authorized per key (`src/policy/eval.rs`
  `authorize`, docs/AUTHORIZATION.md); what a permitted tool does with its
  arguments is the upstream's responsibility.
- Remote attestation of the upstream or of the proxy binary.
- Protection against a compromised host, root/admin attacker, or memory
  scraper.
- Denial of service at the network/OS layer (SYN floods, link saturation).
- HTTP/2 and HTTP/3 upstream behavior; the proxy uses HTTP/1.1 to the upstream.
- Supply-chain compromise of crates, the Rust toolchain, or the build host.
- FIPS certification of the overall system.

## 8. Security invariants worth preserving

Any change to this codebase should preserve these, with a test:

1. The bytes signed are the bytes forwarded: method, path, query, content type,
   timestamp, nonce, and body digest all match the wire request.
2. No request is forwarded unless its nonce is durably recorded (when a WAL is
   configured) and its key passes revocation/allowlist policy.
3. A failed send is never retried; ambiguity is reported, not resolved by
   guessing.
4. No upstream HTTP byte is written before the TLS group check passes.
5. Framing headers from the client are never forwarded; the body is re-framed
   from the verified buffer.
6. Every stream terminates under a byte, idle, lifetime, or global limit, and
   every abort is written to the audit log. Response headers are already sent
   by then, so a failed abort write cannot turn into a `503`: the stream is
   still cut, and the failure goes to stderr and
   `qsentinel_audit_failures_total`. `audit_fail_closed` governs rejections
   only. Successfully forwarded requests are not audited.
7. Audit and replay files have a single writer, an exclusive lock, and
   fail-closed startup on corruption.
8. Metrics carry no secrets and have fixed label cardinality.
9. Loopback is the default listener; remote exposure is explicit and warned
   about.
10. Every untrusted length is capped before allocation: headers (64 KiB), body
    (`max_body_bytes`), envelope fields, stream bytes, audit `detail` (1 KiB,
    in the log and the response), and local state-file lines (64 KiB audit,
    1 KiB replay record). Replay startup fails once live entries exceed
    `max_replay_entries`.
11. A clock before the Unix epoch is an error, never timestamp `0`.