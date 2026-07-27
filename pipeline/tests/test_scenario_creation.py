"""Offline tests for the Stage 1 ScenarioCreationAgent itself (no network / no LLM).

The agent's only outbound dependency is an Anthropic client, injected via ``client=``. These
tests pass a fake client that returns scripted responses, so the full pipeline — parse skip,
generation, JSON extraction, the self-correction repair loop, and fixed-topology mode — runs
deterministically with no API key.

Run with:  python -m pipeline.tests.test_scenario_creation
"""

from __future__ import annotations

from pipeline.agents.scenario_creation import ScenarioCreationAgent
from pipeline.corpus.cybergym import CyberGymProvider
from pipeline.tests.test_contract import _good_scenario


# --------------------------------------------------------------------------- #
# Fake Anthropic client                                                         #
# --------------------------------------------------------------------------- #
class _Block:
    def __init__(self, text: str) -> None:
        self.type = "text"
        self.text = text


class _CreateResponse:
    def __init__(self, text: str) -> None:
        self.content = [_Block(text)]


class _ParseResponse:
    def __init__(self, parsed) -> None:
        self.parsed_output = parsed


class _FakeMessages:
    def __init__(self, create_texts, parse_result=None) -> None:
        self._create_texts = list(create_texts)
        self._parse_result = parse_result
        self.create_calls = 0
        self.parse_calls = 0
        self.last_create_kwargs = None

    def create(self, **kwargs):
        self.last_create_kwargs = kwargs
        idx = min(self.create_calls, len(self._create_texts) - 1)
        self.create_calls += 1
        return _CreateResponse(self._create_texts[idx])

    def parse(self, **kwargs):
        self.parse_calls += 1
        return _ParseResponse(self._parse_result)


class _FakeClient:
    """Mimics the slice of the Anthropic client the agent uses: messages.create / messages.parse."""

    def __init__(self, create_texts, parse_result=None) -> None:
        self.messages = _FakeMessages(create_texts, parse_result)


# --------------------------------------------------------------------------- #
# Tests                                                                          #
# --------------------------------------------------------------------------- #
def _test_pre_parsed_request_skips_parse() -> None:
    """A pre-parsed ScenarioRequest must not trigger a parse call; one good generation = valid."""
    corpus = CyberGymProvider()
    good = _good_scenario()
    client = _FakeClient([good.model_dump_json()])
    agent = ScenarioCreationAgent(corpus, client=client)

    result = agent.create(good.request)

    assert client.messages.parse_calls == 0, "parse should be skipped for a pre-parsed request"
    assert client.messages.create_calls == 1
    assert result.contract_valid, result.problems
    assert result.attempts == 1


def _test_parse_then_generate() -> None:
    """A raw string request routes through messages.parse, then generation."""
    corpus = CyberGymProvider()
    good = _good_scenario()
    client = _FakeClient([good.model_dump_json()], parse_result=good.request)
    agent = ScenarioCreationAgent(corpus, client=client)

    result = agent.create("medium scenario, web + OT, 1 zero-day + 1 cve, lateral across 2 subnets")

    assert client.messages.parse_calls == 1, "raw text should be parsed first"
    assert result.contract_valid, result.problems


def _test_json_fence_extraction() -> None:
    """Generation output wrapped in a ```json fence is still extracted and parsed."""
    corpus = CyberGymProvider()
    good = _good_scenario()
    fenced = "Here is the scenario:\n```json\n" + good.model_dump_json() + "\n```\n"
    client = _FakeClient([fenced])
    agent = ScenarioCreationAgent(corpus, client=client)

    result = agent.create(good.request)
    assert result.contract_valid, result.problems


def _test_repair_loop() -> None:
    """First generation is contract-invalid (vuln count mismatch); the loop repairs on attempt 2."""
    corpus = CyberGymProvider()
    good = _good_scenario()

    broken = _good_scenario()
    broken.vulnerabilities = broken.vulnerabilities[:1]  # request wants 2, scenario now has 1
    client = _FakeClient([broken.model_dump_json(), good.model_dump_json()])
    agent = ScenarioCreationAgent(corpus, client=client, max_repair_attempts=3)

    result = agent.create(good.request)

    assert client.messages.create_calls == 2, "expected one repair re-generation"
    assert result.attempts == 2
    assert result.contract_valid, result.problems


def _test_repair_budget_exhausted() -> None:
    """If every generation is invalid, the agent returns the last attempt with problems listed."""
    corpus = CyberGymProvider()
    broken = _good_scenario()
    broken.vulnerabilities = broken.vulnerabilities[:1]
    client = _FakeClient([broken.model_dump_json()])  # always returns the broken one
    agent = ScenarioCreationAgent(corpus, client=client, max_repair_attempts=2)

    result = agent.create(broken.request)

    assert result.attempts == 2
    assert not result.contract_valid
    assert any("vulnerabilities" in p for p in result.problems), result.problems


def _test_fixed_topology_overwrites_and_skips_base_check() -> None:
    """In topology=... mode the supplied topology is authoritative (copied verbatim) and the
    base-template catalog check is skipped."""
    corpus = CyberGymProvider()
    good = _good_scenario()

    # A provided topology with the SAME hosts/subnets (so assets still resolve) but a non-catalog
    # base_template name — proving the overwrite and the skipped base-template check.
    provided = good.topology.model_copy(update={"base_template": "rampart-external"})

    # The model "returns" a scenario whose topology still claims the old base template; the agent
    # must overwrite it with `provided`.
    client = _FakeClient([good.model_dump_json()])
    agent = ScenarioCreationAgent(corpus, client=client)

    result = agent.create(good.request, topology=provided)

    assert result.scenario.topology.base_template == "rampart-external", "topology not overwritten"
    assert result.contract_valid, result.problems  # base-template check skipped -> clean


def run() -> None:
    _test_pre_parsed_request_skips_parse()
    _test_parse_then_generate()
    _test_json_fence_extraction()
    _test_repair_loop()
    _test_repair_budget_exhausted()
    _test_fixed_topology_overwrites_and_skips_base_check()
    print("OK: ScenarioCreationAgent parse/generate/extract/repair/fixed-topology all pass.")


if __name__ == "__main__":
    run()
