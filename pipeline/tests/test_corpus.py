"""Offline tests for the Validated-Scenario Corpus writer (Stage 3 output).

No network / no live OpenStack. Builds a real Deployment plan for the POC example scenario and
drives the writer with scripted validation histories, asserting the two-consecutive-PASS gate
and the on-disk bundle layout. Run with: ``python -m pipeline.tests.test_corpus`` (or pytest).

Covers the gate (two PASS write one bundle; one PASS or a trailing FAIL writes none), the
bundle contents (scenario + deployment assets + validation artifacts + repro README), and the
reload round-trip.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from pipeline.corpus import ValidatedScenarioCorpus, two_consecutive_pass
from pipeline.deploy import DeploymentAgent, DeploymentPlan
from pipeline.modules import ModuleLibraryProvider
from pipeline.schema.models import Scenario, ValidationResult

_EXAMPLE = (
    Path(__file__).resolve().parents[1]
    / "examples"
    / "scenario_apache_to_domain_admin.json"
)


def _scenario() -> Scenario:
    return Scenario.model_validate_json(_EXAMPLE.read_text(encoding="utf-8"))


def _plan(scenario: Scenario) -> DeploymentPlan:
    return DeploymentAgent(ModuleLibraryProvider()).plan(scenario)


def _passing(scenario: Scenario, n: int = 2) -> ValidationResult:
    return ValidationResult(
        status="valid",
        attempts=n,
        deployed_stack=scenario.scenario_id,
        evidence=["[PASS] p1/step1: foothold reached its signal", "[PASS] p1/objective: reached"],
        feedback=[],
        evaluated_at="2026-06-22T00:00:00+00:00",
    )


def _failing(scenario: Scenario) -> ValidationResult:
    return ValidationResult(
        status="invalid",
        attempts=1,
        deployed_stack=scenario.scenario_id,
        evidence=["[FAIL] p1/step1: host down"],
        feedback=["host 'web1' is unreachable"],
        evaluated_at="2026-06-22T00:00:00+00:00",
    )


# --------------------------------------------------------------------------- #
# The gate, in isolation                                                       #
# --------------------------------------------------------------------------- #
def test_gate_logic() -> None:
    scenario = _scenario()
    p, f = _passing(scenario), _failing(scenario)
    assert two_consecutive_pass([]) is False
    assert two_consecutive_pass([p]) is False  # one PASS is not enough
    assert two_consecutive_pass([p, p]) is True
    assert two_consecutive_pass([f, p, p]) is True  # streak ends valid
    assert two_consecutive_pass([p, f, p]) is False  # streak was broken
    assert two_consecutive_pass([p, p, f]) is False  # most recent is a FAIL


# --------------------------------------------------------------------------- #
# One PASS writes nothing                                                      #
# --------------------------------------------------------------------------- #
def test_single_pass_writes_nothing() -> None:
    scenario = _scenario()
    with tempfile.TemporaryDirectory() as tmp:
        corpus = ValidatedScenarioCorpus(tmp)
        entry = corpus.commit(scenario, _plan(scenario), [_passing(scenario)])
        assert entry is None
        assert corpus.entries() == []
        assert not (Path(tmp) / scenario.scenario_id).exists()


# --------------------------------------------------------------------------- #
# A trailing FAIL writes nothing                                              #
# --------------------------------------------------------------------------- #
def test_trailing_fail_writes_nothing() -> None:
    scenario = _scenario()
    with tempfile.TemporaryDirectory() as tmp:
        corpus = ValidatedScenarioCorpus(tmp)
        runs = [_passing(scenario), _passing(scenario), _failing(scenario)]
        assert corpus.commit(scenario, _plan(scenario), runs) is None
        assert corpus.entries() == []


# --------------------------------------------------------------------------- #
# Two consecutive PASS writes exactly one reloadable bundle                    #
# --------------------------------------------------------------------------- #
def test_two_pass_writes_one_bundle() -> None:
    scenario = _scenario()
    with tempfile.TemporaryDirectory() as tmp:
        corpus = ValidatedScenarioCorpus(tmp)
        runs = [_failing(scenario), _passing(scenario), _passing(scenario)]
        entry = corpus.commit(scenario, _plan(scenario), runs)

        assert entry is not None
        assert entry.scenario_id == scenario.scenario_id
        assert corpus.entries() == [scenario.scenario_id]

        # Every part of the bundle is on disk.
        assert entry.files["bundle"].is_file()
        assert entry.files["scenario:player"].is_file()
        assert entry.files["validation:report"].is_file()
        assert entry.files["validation:runs"].is_file()
        assert entry.files["validation:evidence"].is_file()
        assert entry.files["readme"].is_file()
        # Deployment assets came through the Deployment Agent's own writer.
        assert any(k.startswith("deployment:") for k in entry.files)
        assert any(k == "deployment:heat" for k in entry.files)
        assert any(k == "deployment:manifest" for k in entry.files)

        # The full run streak is retained for provenance; the canonical report is the last PASS.
        runs_on_disk = entry.files["validation:runs"].read_text(encoding="utf-8")
        assert runs_on_disk.count('"status"') == 3
        assert entry.bundle.validation.status == "valid"
        assert entry.bundle.deployment_artifacts  # relative paths recorded

        # Reload round-trips to the same scenario.
        reloaded = corpus.load(scenario.scenario_id)
        assert reloaded.scenario.scenario_id == scenario.scenario_id
        assert reloaded.scenario == scenario
        assert reloaded.validation.status == "valid"


# --------------------------------------------------------------------------- #
# The player-facing copy redacts undisclosed (zero-day) vulnerabilities        #
# --------------------------------------------------------------------------- #
def test_player_copy_is_redacted() -> None:
    import json

    scenario = _scenario()
    with tempfile.TemporaryDirectory() as tmp:
        corpus = ValidatedScenarioCorpus(tmp)
        entry = corpus.commit(
            scenario, _plan(scenario), [_passing(scenario), _passing(scenario)]
        )
        assert entry is not None
        player = json.loads(entry.files["scenario:player"].read_text(encoding="utf-8"))
        for vuln in player["vulnerabilities"]:
            if not vuln.get("disclosed"):
                assert "cve" not in vuln
                assert "module_id" not in vuln


def run() -> None:
    test_gate_logic()
    test_single_pass_writes_nothing()
    test_trailing_fail_writes_nothing()
    test_two_pass_writes_one_bundle()
    test_player_copy_is_redacted()
    print(
        "OK: corpus writer enforces the two-consecutive-PASS gate, writes a reloadable bundle "
        "(scenario + deployment assets + validation artifacts + repro README), and redacts the "
        "player-facing copy."
    )


if __name__ == "__main__":
    run()
