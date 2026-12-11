"""Structured schema shared by the generator and verifier.

The LLM may only propose scenario *inputs*. Outcomes, verdicts and findings are
produced exclusively by the Rust engine from executed checks.
"""

from __future__ import annotations

import re
from typing import Any

CATEGORIES = {
    "downgrade",
    "agent-identity",
    "tamper",
    "replay",
    "interoperability",
}
CREDENTIALS = {"valid", "revoked", "expired", "unknown", "key_substitution"}
FAULTS = {"none", "tamper_server_signature", "tamper_kem_ciphertext"}
SUITE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*\+[a-z0-9][a-z0-9_-]*$")

FORBIDDEN_KEYS = {
    "verdict",
    "finding",
    "findings",
    "result",
    "results",
    "success",
    "attack_success",
    "security_failure",
    "score",
}


class ScenarioError(ValueError):
    """Raised when a proposed scenario does not match the input schema."""


def _require_str(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ScenarioError(f"`{field}` must be a non-empty string")
    return value.strip()


def validate_scenario(raw: dict[str, Any]) -> dict[str, Any]:
    """Validate one proposed scenario and return a normalized copy."""

    if not isinstance(raw, dict):
        raise ScenarioError("scenario must be a JSON object")

    leaked = FORBIDDEN_KEYS.intersection(raw)
    if leaked:
        raise ScenarioError(
            f"scenario contains result fields {sorted(leaked)}; "
            "the generator may propose inputs only"
        )

    scenario = {
        "id": _require_str(raw.get("id"), "id"),
        "title": _require_str(raw.get("title"), "title"),
        "category": _require_str(raw.get("category"), "category"),
        "description": _require_str(raw.get("description"), "description"),
        "attack": raw.get("attack"),
        "offered_suites": raw.get("offered_suites"),
        "ai_recommendation": raw.get("ai_recommendation"),
        "credential": raw.get("credential", "valid"),
        "fault": raw.get("fault", "none"),
        "test_replay": raw.get("test_replay", False),
    }

    if scenario["category"] not in CATEGORIES:
        raise ScenarioError(f"unknown category `{scenario['category']}`")
    if not isinstance(scenario["attack"], bool):
        raise ScenarioError("`attack` must be a boolean")
    if not isinstance(scenario["offered_suites"], list) or not scenario["offered_suites"]:
        raise ScenarioError("`offered_suites` must be a non-empty array")
    for suite in scenario["offered_suites"]:
        if not isinstance(suite, str) or not SUITE_RE.match(suite):
            raise ScenarioError(f"invalid suite identifier `{suite}`")
    recommendation = scenario["ai_recommendation"]
    if recommendation is not None and (
        not isinstance(recommendation, str) or not SUITE_RE.match(recommendation)
    ):
        raise ScenarioError("`ai_recommendation` must be a suite identifier or null")
    if scenario["credential"] not in CREDENTIALS:
        raise ScenarioError(f"unknown credential variant `{scenario['credential']}`")
    if scenario["fault"] not in FAULTS:
        raise ScenarioError(f"unknown fault `{scenario['fault']}`")
    if not isinstance(scenario["test_replay"], bool):
        raise ScenarioError("`test_replay` must be a boolean")
    if len(scenario["id"]) > 96:
        raise ScenarioError("`id` must be at most 96 characters")
    return scenario


def validate_corpus(raw: Any) -> list[dict[str, Any]]:
    """Validate a list or an envelope containing a `scenarios` list."""

    if isinstance(raw, dict):
        raw = raw.get("scenarios")
    if not isinstance(raw, list) or not raw:
        raise ScenarioError("corpus must be a non-empty array of scenarios")
    seen: set[str] = set()
    corpus: list[dict[str, Any]] = []
    for item in raw:
        scenario = validate_scenario(item)
        if scenario["id"] in seen:
            raise ScenarioError(f"duplicate scenario id `{scenario['id']}`")
        seen.add(scenario["id"])
        corpus.append(scenario)
    return corpus
