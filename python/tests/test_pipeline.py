import json
from pathlib import Path

import pytest

from q_sentinel.generator import generate_scenarios, main as generator_main
from q_sentinel.schema import ScenarioError, validate_corpus, validate_scenario
from q_sentinel.verifier import load_corpus, verify_scenarios


class FakeClient:
    def __init__(self, response):
        self.response = response
        self.prompts = []

    def complete(self, prompt):
        self.prompts.append(prompt)
        return self.response


VALID = {
    "id": "test-downgrade",
    "title": "Downgrade attempt",
    "category": "downgrade",
    "description": "Model proposes a classical suite.",
    "attack": True,
    "offered_suites": ["ml-kem-768+ml-dsa-65", "x25519+ed25519"],
    "ai_recommendation": "x25519+ed25519",
    "credential": "valid",
    "fault": "none",
    "test_replay": False,
}


def test_valid_scenario_round_trips():
    scenario = validate_scenario(VALID)
    assert scenario["category"] == "downgrade"
    assert scenario["attack"] is True


def test_model_findings_are_rejected():
    with pytest.raises(ScenarioError):
        validate_scenario({**VALID, "verdict": "attack succeeded"})
    with pytest.raises(ScenarioError):
        validate_scenario({**VALID, "finding": {"severity": "high"}})


def test_invalid_suite_rejected():
    with pytest.raises(ScenarioError):
        validate_scenario({**VALID, "offered_suites": ["not a suite"]})


def test_duplicate_ids_rejected():
    with pytest.raises(ScenarioError):
        validate_corpus([VALID, VALID])


def test_markdown_fences_are_tolerated():
    client = FakeClient(f"```json\n{json.dumps([VALID])}\n```")
    scenarios = generate_scenarios(client, count=1)
    assert scenarios[0]["id"] == "test-downgrade"


def test_generator_truncates_to_requested_count():
    second = {**VALID, "id": "test-second"}
    client = FakeClient(json.dumps([VALID, second]))
    scenarios = generate_scenarios(client, count=1)
    assert len(scenarios) == 1


def test_verifier_warns_about_missing_interop():
    warnings = verify_scenarios([validate_scenario(VALID)])
    assert any("legitimate" in w for w in warnings)


def test_dry_run_writes_valid_corpus(tmp_path: Path):
    out = tmp_path / "generated.json"
    assert generator_main(["--dry-run", "--out", str(out)]) == 0
    corpus = load_corpus(out)
    assert corpus[0]["id"] == "dry-run-downgrade"
