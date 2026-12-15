# Q-Sentinel Identity Model

Version: 0.4.0-dev. This document describes the current key identity model,
its limitations, and the planned evolution.

## 1. Current model (0.3.x — 0.4.x)

Each agent that signs requests holds an ML-DSA-65 keypair. The keypair is
generated with `q-sentinel keygen`. The only stable identifier is the
SHA3-256 fingerprint of the public key (verifying key):

```
fingerprint = hex(sha3_256(public_key_bytes))
```

The policy file uses fingerprints for allowlisting and revocation:

```toml
allowed_key_sha3 = [
  "aabbcc...64 hex chars",
]
revoked_key_sha3 = [
  "ddeeff...64 hex chars",
]
```

There is no concept of a named agent separate from its key. If an agent
rotates its key, the new key has a different fingerprint and is treated as a
completely new identity by the policy. The operator must add the new
fingerprint and optionally remove the old one.

## 2. Limitations of the current model

- **No stable identity across key rotations.** A rotated key cannot prove
  continuity with its predecessor. The operator must manually update policy.
- **No multi-key identity.** An agent cannot hold multiple active keys that
  are all associated with the same identity (e.g., for gradual rotation).
- **No key expiration.** The policy has no notion of a key's validity period.
  Revocation is the only way to retire a key.
- **No human-readable names.** Fingerprints are opaque; `audit-check` output
  shows fingerprints, not agent names.
- **No per-identity authorization.** The `allowed_methods` field applies
  globally. All allowed keys have the same method permissions.

## 3. Planned improvements (Phase 3)

A future `identities` table in the policy will associate human-readable names
with key fingerprints:

```toml
[identities]
"aabbcc...64 hex chars" = { name = "code-assistant", description = "Claude Code agent" }
```

This will:
- Surface the agent name in audit log entries.
- Enable per-identity method restrictions (future work after the table exists).
- Allow `q-sentinel identity inspect <fingerprint>` to print the name.

Key rotation will require an operator action (add the new fingerprint to
both `identities` and `allowed_key_sha3`, optionally revoke the old one).
Automatic rotation is not planned; the security invariant is that key
replacement requires explicit operator authorization.

## 4. Key lifecycle workflow (current)

```
# 1. Generate a keypair
q-sentinel keygen --out-dir ./keys
# → prints fingerprint (sha3-256)

# 2. Register in policy.toml
#    Change deployment_mode to "secure" and add the fingerprint:
deployment_mode = "secure"
allowed_key_sha3 = ["<fingerprint>"]

# 3. Validate the policy
q-sentinel policy validate --policy policy.toml

# 4. Run the proxy
q-sentinel proxy --policy policy.toml --upstream https://...

# 5. To revoke a key (e.g. after compromise)
#    Add the fingerprint to revoked_key_sha3 and restart
revoked_key_sha3 = ["<fingerprint>"]
# Revocation takes effect at next proxy startup (policy is immutable at runtime).
```

## 5. Private key storage

The seed (32 bytes, hex-encoded) is written to `agent.priv` with mode 0600
on Unix. On Windows, the operator must configure ACLs. There is no OS keystore
or HSM integration.

The seed is zeroized from memory after use. This is best-effort: allocator
copies and compiler moves can leave stale bytes. See SECURITY-FINDINGS.md §P4.

## 6. What is not provided

- Encrypted private key storage.
- Hardware security module (HSM) integration.
- PKCS#11 or OS keystore integration.
- Automatic key expiration.
- Multi-party key generation.
- Certificate-based identity (the system uses raw public keys, not X.509).
