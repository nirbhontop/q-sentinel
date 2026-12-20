# Q-Sentinel Identity Model

Applies to `main` after v0.4.3 (unreleased).

## 1. Model

Each agent that signs requests holds an ML-DSA-65 keypair made with
`q-sentinel keygen`. The key's identifier is the SHA3-256 fingerprint of the
public key:

```
fingerprint = hex(sha3_256(public_key_bytes))
```

An `[[identity]]` table gives a fingerprint a name and its own method and
tool grants (see [AUTHORIZATION](AUTHORIZATION.md) section 2):

```toml
[[identity]]
name = "code-assistant"
key_sha3 = "<fingerprint>"
allowed_methods = ["initialize", "notifications/initialized", "tools/list", "tools/call"]
allowed_tools = ["read_file"]
```

The name appears in the audit `detail` of every authorization denial for that
key (`identity=code-assistant`). `allowed_key_sha3` still works for keys that
need only the global lists. `revoked_key_sha3` beats both.

## 2. Limitations

- **One key per identity.** A fingerprint may be bound to one identity only.
  Rotation is: add a new `[[identity]]` for the new key (a different name,
  e.g. `code-assistant-2`), restart, then remove the old table or revoke its
  fingerprint and restart again.
- **No key expiration.** Revocation is the only way to retire a key.
- **No runtime changes.** The policy is loaded once; every grant or
  revocation takes effect at the next start.
- **Identity is the key.** Whoever holds the seed file is the identity. The
  seed is protected by file permissions only (section 5).

## 3. Key lifecycle

```
# 1. Generate a keypair; note the printed fingerprint
q-sentinel keygen --out-dir ./keys

# 2. Register it (secure mode is the default)
[[identity]]
name = "agent-1"
key_sha3 = "<fingerprint>"
allowed_tools = ["search"]

# 3. Check the effective grant
q-sentinel policy explain --policy policy.toml --fingerprint <fingerprint> \
  --method tools/call --tool search

# 4. Run the proxy
q-sentinel proxy --policy policy.toml --upstream https://...

# 5. Revoke after compromise: add the fingerprint and restart
revoked_key_sha3 = ["<fingerprint>"]
```

## 4. Secure mode requirements

Secure mode is the default when `deployment_mode` is omitted. The proxy
refuses to start unless signatures are required, at least one key is trusted,
replay state is persistent, classical TLS fallback is off and audit failures
fail closed. On Unix it also refuses a policy file writable by its group or
by other users, because the policy is the trust root.

## 5. Private key storage

The seed (32 bytes, hex-encoded) is written to `agent.priv` with mode 0600
on Unix. On Windows, the operator must configure ACLs. There is no OS keystore
or HSM integration.

The seed is zeroized from memory after use. This is best-effort: allocator
copies and compiler moves can leave stale bytes. See SECURITY-FINDINGS.md §P4.
`ml-dsa`'s own `SigningKey` handling of the expanded key is not verified here.

## 6. What is not provided

- Encrypted private key storage.
- Hardware security module (HSM) integration.
- PKCS#11 or OS keystore integration.
- Automatic key expiration.
- Multi-party key generation.
- Certificate-based identity (the system uses raw public keys, not X.509).
