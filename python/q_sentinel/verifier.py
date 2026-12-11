"""Independent verification of generated scenario files.

The verifier enforces three rules:

1. Every scenario must match the input schema.
2. Model-supplied verdicts, findings and scores are rejected outright.
3. Only the Rust engine may produce outcomes; this module never does.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .schema import ScenarioError, validate_corpus


def load_corpus(path: Path) -> list[dict[str, Any]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    return validate_corpus(raw)


def verify_scenarios(scenarios: list[dict[str, Any]]) -> list[str]:
    """Return human-readable warnings that do not invalidate the corpus."""

    warnings: list[str] = []
    if not any(not s["attack"] for s in scenarios):
        warnings.append("corpus contains no legitimate interoperability scenario")
    if not any(s["attack"] for s in scenarios):
        warnings.append("corpus contains no attack scenario")
    if len(scenarios) > 200:
        warnings.append("corpus is large; benchmark latency will grow linearly")
    for scenario in scenarios:
        if scenario["category"] == "downgrade" and not any(
            "ml-kem" in suite for suite in scenario["offered_suites"]
        ):
            warnings.append(
                f"{scenario['id']}: downgrade scenario offers no PQC suite"
            )
    return warnings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify generated scenarios")
    parser.add_argument("path", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        scenarios = load_corpus(args.path)
    except (OSError, json.JSONDecodeError, ScenarioError) as error:
        print(f"INVALID: {error}", file=sys.stderr)
        return 1

    warnings = verify_scenarios(scenarios)
    if args.json:
        print(
            json.dumps(
                {
                    "valid": True,
                    "scenarios": len(scenarios),
                    "warnings": warnings,
                },
                indent=2,
            )
        )
    else:
        print(f"valid: {len(scenarios)} scenarios")
        for warning in warnings:
            print(f"warning: {warning}")
        print("outcomes must be produced by the Rust engine, never by the model")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
