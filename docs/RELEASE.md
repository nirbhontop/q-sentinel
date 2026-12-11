# Q-SENTINEL release

Deterministic post-quantum cryptographic policy enforcement and adversarial
testing for AI agent ecosystems.

## Downloads

| Platform | Archive |
|---|---|
| Windows x86_64 | `q-sentinel-<version>-windows-x86_64.zip` |
| Linux x86_64 | `q-sentinel-<version>-linux-x86_64.tar.gz` |
| macOS Apple silicon | `q-sentinel-<version>-macos-arm64.tar.gz` |
| macOS Intel | `q-sentinel-<version>-macos-x86_64.tar.gz` |
| Checksums | `checksums.txt` (SHA-256 for every archive) |

Each archive contains `q-sentinel` and `q-sentinel-mcp`, plus `SKILL.md`,
`README.md`, `LICENSE`, `configs/` and `docs/`.

## Verify

```bash
sha256sum -c checksums.txt          # Linux
shasum -a 256 -c checksums.txt      # macOS
```

On Windows:

```powershell
Get-FileHash q-sentinel-<version>-windows-x86_64.zip -Algorithm SHA256
```

## Quick start

```bash
tar -xzf q-sentinel-<version>-linux-x86_64.tar.gz
cd q-sentinel-<version>-linux-x86_64
./q-sentinel benchmark --format both
./q-sentinel attack --suite downgrade
./q-sentinel verify --policy strict-pqc --offer x25519+ed25519
```

Artifacts land in `q-sentinel-artifacts/` as JSON and Markdown.

On macOS, the archives are unsigned. If Gatekeeper blocks the first run:

```bash
xattr -d com.apple.quarantine q-sentinel q-sentinel-mcp
```

The Linux build targets glibc 2.35 or newer (Ubuntu 22.04 baseline).

## MCP

Register the server in Claude Code, OpenCode, or any MCP client:

```json
{
  "mcpServers": {
    "q-sentinel": {
      "command": "/path/to/q-sentinel-mcp",
      "args": []
    }
  }
}
```

On Windows use `q-sentinel-mcp.exe` and an escaped absolute path.

## What this release contains

- 14-scenario adversarial corpus across downgrade, identity, tamper, replay and interoperability.
- Three-configuration benchmark: AI baseline, fixed strict, Q-SENTINEL enforcement.
- Real ML-KEM-768/1024 and ML-DSA-65/87 operations, never reimplemented.
- CLI with `scan`, `verify`, `attack`, `benchmark`, `report` and `corpus`.
- MCP stdio server with seven controlled testing tools.
- Python OpenRouter generator with schema verifier and dry-run mode.
- Docker build plus compose profile with no network and dropped capabilities.
- Claude skill in `SKILL.md` and `configs/` policy profiles.

## Limitations

The negotiation is a laboratory model, not TLS. RustCrypto ML-KEM/ML-DSA are
maintained and specification-conformant but have not received an independent
public audit. Results describe this framework's enforcement logic under
controlled conditions. Absence of a finding is not proof of security.
