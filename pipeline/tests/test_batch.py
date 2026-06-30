"""Offline tests for the batch scenario runner (no network / no LLM).

The batch orchestration takes an injected agent, so we drive it with a fake that returns canned
results — verifying topology discovery, per-topology output files, the manifest, parse-once
behavior, heat emission, and invalid-result reporting.

Run with:  python -m pipeline.tests.test_batch
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import yaml

from pipeline.agents.scenario_creation import ScenarioResult
from pipeline.run_batch import discover_topologies, run_batch
from pipeline.tests.test_contract import _good_scenario


def _write_topology(path: Path, host: str = "h1") -> None:
    heat = {
        "type": "generator",
        "hosts": {host: {"image": "bare_ubuntu22", "flavor": "small_flavor", "subnet": "enterprise"}},
        "subnets": {"enterprise": {}},
    }
    path.write_text(yaml.safe_dump(heat, sort_keys=False), encoding="utf-8")


def _write_bad_topology(path: Path) -> None:
    """A topology a real loader rejects: the host has no image/flavor."""
    heat = {"type": "generator", "hosts": {"h1": {"subnet": "enterprise"}}, "subnets": {"enterprise": {}}}
    path.write_text(yaml.safe_dump(heat, sort_keys=False), encoding="utf-8")


class _FakeAgent:
    """Implements the slice run_batch uses: parse_request + create."""

    def __init__(self, *, valid: bool = True) -> None:
        self.valid = valid
        self.parse_calls = 0
        self.create_topologies = []

    def parse_request(self, text):
        self.parse_calls += 1
        return _good_scenario().request

    def create(self, request, *, topology=None, feedback=None):
        self.create_topologies.append(topology)
        scenario = _good_scenario().model_copy(update={"topology": topology})
        problems = [] if self.valid else ["request asks for 2 vulnerabilities but scenario has 1"]
        return ScenarioResult(
            scenario=scenario, request=request, problems=problems, attempts=1 if self.valid else 3
        )


def _test_discover_topologies() -> None:
    with tempfile.TemporaryDirectory() as d:
        dd = Path(d)
        _write_topology(dd / "b.yaml")
        _write_topology(dd / "a.yml")
        (dd / "notes.txt").write_text("ignore me", encoding="utf-8")
        found = discover_topologies([dd])
        assert [f.name for f in found] == ["a.yml", "b.yaml"], found  # sorted, non-yaml excluded

        explicit = discover_topologies([dd / "b.yaml"])
        assert [f.name for f in explicit] == ["b.yaml"]

        # Absolute glob patterns must work (Path().glob rejects them; stdlib glob is used).
        globbed = discover_topologies([str(dd / "*.yaml")])
        assert [f.name for f in globbed] == ["b.yaml"]

    try:
        discover_topologies(["/nope/does-not-exist.yaml"])
        raise AssertionError("expected FileNotFoundError")
    except FileNotFoundError:
        pass


def _test_run_batch_isolates_failures() -> None:
    """A malformed topology is recorded with an error; the rest of the batch still runs."""
    with tempfile.TemporaryDirectory() as d:
        dd = Path(d)
        _write_bad_topology(dd / "bad.yaml")
        _write_topology(dd / "good.yaml")
        out = dd / "out"
        agent = _FakeAgent(valid=True)

        # default loader = real load_rampart_yaml, which rejects the bad topology
        results = run_batch(discover_topologies([dd]), _good_scenario().request, agent, out)

        assert len(results) == 2
        by_stem = {Path(r["topology"]).stem: r for r in results}
        assert by_stem["bad"]["contract_valid"] is False
        assert "error" in by_stem["bad"] and by_stem["bad"]["scenario"] is None
        assert by_stem["good"]["contract_valid"] is True  # batch did not abort
        assert (out / "good.scenario.json").exists()
        assert len(agent.create_topologies) == 1  # create only reached for the good topology


def _test_run_batch_valid_parses_once() -> None:
    with tempfile.TemporaryDirectory() as d:
        dd = Path(d)
        _write_topology(dd / "t1.yaml", host="h1")
        _write_topology(dd / "t2.yaml", host="h2")
        out = dd / "out"
        agent = _FakeAgent(valid=True)

        results = run_batch(discover_topologies([dd]), "raw NL request text", agent, out)

        assert agent.parse_calls == 1, "raw request should be parsed exactly once for the batch"
        assert len(agent.create_topologies) == 2
        assert len(results) == 2 and all(r["contract_valid"] for r in results)
        assert (out / "t1.scenario.json").exists()
        assert (out / "t2.scenario.json").exists()
        manifest = json.loads((out / "batch_manifest.json").read_text())
        assert len(manifest) == 2 and {Path(m["topology"]).stem for m in manifest} == {"t1", "t2"}


def _test_run_batch_preparsed_skips_parse_and_emits_heat() -> None:
    with tempfile.TemporaryDirectory() as d:
        dd = Path(d)
        _write_topology(dd / "t1.yaml")
        out = dd / "out"
        agent = _FakeAgent(valid=True)

        results = run_batch(
            discover_topologies([dd]), _good_scenario().request, agent, out, emit_heat=True
        )
        assert agent.parse_calls == 0, "a pre-parsed request must not be parsed again"
        assert (out / "t1.heat.yaml").exists()
        heat = yaml.safe_load((out / "t1.heat.yaml").read_text())
        assert heat["type"] == "generator"
        assert "heat" in results[0]


def _test_run_batch_invalid_reported() -> None:
    with tempfile.TemporaryDirectory() as d:
        dd = Path(d)
        _write_topology(dd / "t1.yaml")
        out = dd / "out"
        agent = _FakeAgent(valid=False)

        results = run_batch(discover_topologies([dd]), _good_scenario().request, agent, out)
        assert results[0]["contract_valid"] is False
        assert results[0]["problems"], "invalid result should carry problem strings"


def run() -> None:
    _test_discover_topologies()
    _test_run_batch_valid_parses_once()
    _test_run_batch_preparsed_skips_parse_and_emits_heat()
    _test_run_batch_invalid_reported()
    _test_run_batch_isolates_failures()
    print("OK: batch runner (discover/abs-glob/valid/parse-once/heat/invalid/isolation) all pass.")


if __name__ == "__main__":
    run()
