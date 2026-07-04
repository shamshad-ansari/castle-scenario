"""Offline tests for the Scenario Creation Agent (no network / no LLM).

A stubbed Anthropic client returns canned scenario JSON, so the agent's selection from the
Vulnerability-Module Library, contract validation, and self-correction loop are exercised
without any API calls. The committed example scenario doubles as the canned model output, so
these tests also guard that the example stays contract-valid against the bundled seed library.

Run with:  python -m pipeline.tests.test_creation   (or under pytest if installed).
"""

from __future__ import annotations

import json
from pathlib import Path

from pipeline.agents.scenario_creation import ScenarioCreationAgent
from pipeline.modules import ModuleLibraryProvider
from pipeline.schema.models import Scenario
from pipeline.validate import validate_scenario

EXAMPLE = (
    Path(__file__).resolve().parent.parent / "examples" / "scenario_apache_to_domain_admin.json"
)


# --------------------------------------------------------------------------- #
# A stub Anthropic client: messages.create() replays a queue of canned texts.  #
# --------------------------------------------------------------------------- #
class _Block:
    def __init__(self, text: str) -> None:
        self.type = "text"
        self.text = text


class _Message:
    def __init__(self, text: str) -> None:
        self.content = [_Block(text)]


class _Messages:
    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        return _Message(self._responses.pop(0))


class _StubClient:
    def __init__(self, responses):
        self.messages = _Messages(responses)


def _example_scenario() -> Scenario:
    return Scenario.model_validate_json(EXAMPLE.read_text(encoding="utf-8"))


def test_committed_example_is_contract_valid() -> None:
    """The example scenario must validate against the bundled seed library, chaining proof and
    all — it is the demoable POC artifact."""
    scenario = _example_scenario()
    problems = validate_scenario(scenario, ModuleLibraryProvider())
    assert problems == [], f"committed example should be valid, got: {problems}"


def test_creates_valid_scenario_from_library() -> None:
    """One clean generation: the agent returns a contract-valid scenario whose every placed
    vuln references a real library module, and the zero-day knob yields an undisclosed vuln."""
    scenario = _example_scenario()
    library = ModuleLibraryProvider()
    # The committed example is the AD vertical slice, which is library-valid but not yet runnable
    # here (Windows priming); opt out of the runnable gate to exercise the selection/validation
    # path against it. Runnable gating is covered by test_modules.py.
    agent = ScenarioCreationAgent(
        library,
        client=_StubClient([EXAMPLE.read_text(encoding="utf-8")]),
        require_runnable=False,
    )

    # Pass the parsed request directly so no request-parsing API call is needed.
    result = agent.create(scenario.request)

    assert result.contract_valid, f"expected a valid scenario, got: {result.problems}"
    assert result.attempts == 1
    assert result.candidates, "the agent should have considered library candidates"
    for v in result.scenario.vulnerabilities:
        assert library.get(v.module_id) is not None, f"module '{v.module_id}' not in library"

    zero_days = [v for v in result.scenario.vulnerabilities if v.classification == "zero_day"]
    assert zero_days, "the request asked for a zero-day"
    assert all(v.disclosed is False for v in zero_days), "a zero-day must be undisclosed"


def test_self_correction_folds_validator_feedback() -> None:
    """A first attempt that breaks the chain is rejected by the validator; the agent feeds the
    problems back and regenerates a valid scenario on the next attempt."""
    scenario = _example_scenario()

    # Break the chain: the credential-harvest step no longer grants domain_user_creds, so the
    # downstream ESC1 step's precondition becomes unsatisfiable.
    broken = scenario.model_copy(deep=True)
    creds = next(v for v in broken.vulnerabilities if v.id == "v_creds")
    creds.grants = ["user_shell_on:web"]
    assert validate_scenario(broken, ModuleLibraryProvider()), "broken scenario should be invalid"

    library = ModuleLibraryProvider()
    client = _StubClient([broken.model_dump_json(), EXAMPLE.read_text(encoding="utf-8")])
    agent = ScenarioCreationAgent(
        library, client=client, max_repair_attempts=3, require_runnable=False
    )

    result = agent.create(scenario.request)

    assert result.attempts == 2, "should take a repair round to converge"
    assert result.contract_valid, f"should be valid after repair, got: {result.problems}"

    # The second generation call must carry the validator's feedback back to the model.
    assert len(client.messages.calls) == 2
    second_call = json.dumps(client.messages.calls[1]["messages"])
    assert "precondition is unsatisfied" in second_call, "validator feedback was not folded back"


def run() -> None:
    test_committed_example_is_contract_valid()
    test_creates_valid_scenario_from_library()
    test_self_correction_folds_validator_feedback()
    print(
        "OK: the creation agent selects real library modules, produces a contract-valid "
        "chain-checked scenario with an undisclosed zero-day, and folds validator feedback "
        "back through its self-correction loop; the committed example stays valid against the "
        "bundled seed library."
    )


if __name__ == "__main__":
    run()
