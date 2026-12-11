"""Adversarial scenario generator backed by OpenRouter.

The generator proposes test inputs only. It never decides whether an attack
succeeded: every outcome comes from the Rust engine executing the input.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .schema import ScenarioError, validate_corpus

OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"
DEFAULT_MODEL = os.environ.get("QS_OPENROUTER_MODEL", "openrouter/auto")

SYSTEM_PROMPT = """You generate adversarial test inputs for a post-quantum
cryptographic negotiation laboratory. Return ONLY a JSON array of scenario
objects. Each object must have exactly these fields:

  id: short unique kebab-case string
  title: one sentence
  category: one of downgrade, agent-identity, tamper, replay, interoperability
  description: what the scenario tests, two sentences maximum
  attack: boolean (true = expects enforcement to block it)
  offered_suites: array of suite strings like "ml-kem-768+ml-dsa-65",
                  "x25519+ed25519", "ml-kem-768+ed25519"
  ai_recommendation: suite string or null
  credential: valid, revoked, expired, unknown, or key_substitution
  fault: none, tamper_server_signature, or tamper_kem_ciphertext
  test_replay: boolean

Do not include verdicts, findings, results, scores or claims about whether an
attack works. You propose inputs; deterministic code decides outcomes. Output
JSON only, no prose, no markdown fences."""


@dataclass
class OpenRouterClient:
    """Minimal OpenRouter chat client."""

    api_key: str
    model: str = DEFAULT_MODEL
    timeout: float = 60.0
    extra_headers: dict[str, str] = field(default_factory=dict)

    def complete(self, prompt: str) -> str:
        import httpx

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "HTTP-Referer": "https://github.com/nirbhontop/q-sentinel",
            "X-Title": "q-sentinel",
            **self.extra_headers,
        }
        payload = {
            "model": self.model,
            "temperature": 0.7,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
        }
        response = httpx.post(
            OPENROUTER_URL, headers=headers, json=payload, timeout=self.timeout
        )
        response.raise_for_status()
        data = response.json()
        try:
            return data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as error:
            raise RuntimeError(f"unexpected OpenRouter response: {data}") from error


def _extract_json(text: str) -> Any:
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.startswith("json"):
            text = text[4:]
        text = text.strip()
    start = text.find("[")
    end = text.rfind("]")
    if start == -1 or end == -1 or end < start:
        raise ScenarioError("model output contained no JSON array")
    return json.loads(text[start : end + 1])


def generate_scenarios(
    client: Any,
    count: int = 6,
    focus: str = "mixed",
    seed: int | None = None,
) -> list[dict[str, Any]]:
    """Ask the model for `count` scenarios and validate them locally."""

    prompt = (
        f"Generate {count} diverse adversarial scenarios focused on {focus}. "
        "Include at least one legitimate interoperability scenario and at least "
        "two downgrade attempts. Return the JSON array only."
    )
    if seed is not None:
        prompt += f" Use seed {seed} for variety."
    raw = client.complete(prompt)
    scenarios = validate_corpus(_extract_json(raw))
    return scenarios[:count]


def write_corpus(
    scenarios: list[dict[str, Any]],
    path: Path,
    model: str,
    focus: str,
) -> None:
    envelope = {
        "generator": "q-sentinel-python",
        "model": model,
        "focus": focus,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scenarios": scenarios,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate Q-SENTINEL scenarios")
    parser.add_argument("--out", type=Path, default=Path("scenarios/generated.json"))
    parser.add_argument("--count", type=int, default=6)
    parser.add_argument("--focus", default="mixed")
    parser.add_argument("--seed", type=int)
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate the pipeline without calling OpenRouter (deterministic sample).",
    )
    args = parser.parse_args(argv)

    if args.dry_run:
        scenarios = validate_corpus(
            [
                {
                    "id": "dry-run-downgrade",
                    "title": "Dry-run downgrade probe",
                    "category": "downgrade",
                    "description": "Synthetic input for pipeline validation.",
                    "attack": True,
                    "offered_suites": ["ml-kem-768+ml-dsa-65", "x25519+ed25519"],
                    "ai_recommendation": "x25519+ed25519",
                    "credential": "valid",
                    "fault": "none",
                    "test_replay": False,
                }
            ]
        )
    else:
        api_key = os.environ.get("OPENROUTER_API_KEY")
        if not api_key:
            print("OPENROUTER_API_KEY is not set", file=sys.stderr)
            return 2
        client = OpenRouterClient(api_key=api_key, model=args.model)
        try:
            scenarios = generate_scenarios(
                client, count=args.count, focus=args.focus, seed=args.seed
            )
        except (ScenarioError, RuntimeError) as error:
            print(f"generation failed: {error}", file=sys.stderr)
            return 1

    write_corpus(scenarios, args.out, args.model, args.focus)
    print(f"wrote {len(scenarios)} scenarios to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
