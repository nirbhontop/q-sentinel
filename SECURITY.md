# Security Policy

## Supported versions

Security fixes are applied to the latest release on `main`.

## Reporting a vulnerability

Open a private GitHub security advisory or contact the maintainer listed in
`Cargo.toml`. Include a reproducible scenario or test; reports without
executable evidence are classified INCONCLUSIVE by design.

## Scope

In scope:

- cryptographic policy bypasses;
- unauthorized suite downgrades;
- signature, identity or replay enforcement gaps;
- MCP tool behavior that can mutate policy or fabricate results;
- artifact integrity issues.

Out of scope:

- the cryptographic primitives themselves (report upstream to RustCrypto);
- side channels in `ml-kem` / `ml-dsa`;
- issues requiring a compromised host;
- attacks against systems the reporter does not own.

## Cryptographic status

`ml-kem` and `ml-dsa` are maintained and specification-conformant but have not
received an independent public audit. Production deployments should evaluate an
audited backend such as libcrux or OpenSSL 3.5.
