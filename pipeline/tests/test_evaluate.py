"""Offline tests for the Evaluation Agent (Stage 3).

No network / no live OpenStack / no nmap binary. The reachability probe and exploit runner are
mocked so the agent's logic — reachability, the readiness-gate + retry + success_signal policy,
live chaining, and the ValidationResult it emits — is exercised deterministically. Run with:
``python -m pipeline.tests.test_evaluate`` (or under pytest).

Covers one PASS and several FAIL modes (unreachable host, service never ready, failed
success_signal, broken chaining, unreached objective), plus proof that the FAIL feedback routes
back through ``ScenarioCreationAgent.create(request, feedback=...)``.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Dict, List, Optional, Set, Tuple

from pipeline.evaluate import (
    Endpoint,
    EvaluationAgent,
    ExploitOutcome,
    ExploitRunner,
    PivotError,
    PivotRouter,
    PortStatus,
    ReachabilityProbe,
    SubprocessExploitRunner,
)
from pipeline.modules import ModuleLibraryProvider
from pipeline.schema.models import Scenario

_EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
_EXAMPLE = _EXAMPLES / "scenario_apache_to_domain_admin.json"
_PIVOT_EXAMPLE = _EXAMPLES / "scenario_linux_pivot.json"


def _scenario() -> Scenario:
    return Scenario.model_validate_json(_EXAMPLE.read_text(encoding="utf-8"))


def _pivot_scenario() -> Scenario:
    return Scenario.model_validate_json(_PIVOT_EXAMPLE.read_text(encoding="utf-8"))


def _pivot_manifest() -> dict:
    # web1 is the internet-facing foothold; app1 is internal and reached through it.
    return {
        "scenario_id": "apache-to-internal-pivot",
        "stack_name": "apache-to-internal-pivot",
        "hosts": {
            "web1": {"floating_ip": "203.0.113.10", "internal_ip": "10.0.5.10"},
            "app1": {"internal_ip": "10.0.6.20", "pivot": "web1"},
        },
        "module_artifacts": [],
    }


def _manifest(scenario: Scenario) -> dict:
    # Mirrors the Deployment Agent manifest shape: floating-IP placeholder for external hosts.
    return {
        "scenario_id": scenario.scenario_id,
        "stack_name": scenario.scenario_id,
        "hosts": {"web1": {"floating_ip": "203.0.113.10"}},
        "module_artifacts": [],
    }


class MockProbe(ReachabilityProbe):
    """Reachability over a fixed world: every address is up and every port open unless listed.

    ``down`` names unreachable hosts (by address); ``closed`` names shut ports as
    ``(address, port)`` pairs.
    """

    def __init__(
        self,
        *,
        down: Set[str] = frozenset(),
        closed: Set[Tuple[str, int]] = frozenset(),
    ) -> None:
        self.down = set(down)
        self.closed = set(closed)

    def host_up(self, address: str) -> bool:
        return address not in self.down

    def scan_port(self, address: str, port: int) -> PortStatus:
        if address in self.down or (address, port) in self.closed:
            return PortStatus(open=False)
        return PortStatus(open=True, service="mock", banner="mock-banner")


class MockRunner(ExploitRunner):
    """Exploit runner whose outcome is scripted per ``(address, port)``.

    ``non_exploitable`` pairs return ``signal_observed=False`` but ``exit_code=0`` — exactly the
    case that proves the agent asserts the success_signal and never trusts the exit code.
    """

    def __init__(self, *, non_exploitable: Set[Tuple[str, int]] = frozenset()) -> None:
        self.non_exploitable = set(non_exploitable)
        self.calls: List[Tuple[str, int]] = []

    def run(self, *, command: str, success_signal: str, host: str, port: int) -> ExploitOutcome:
        self.calls.append((host, port))
        if (host, port) in self.non_exploitable:
            return ExploitOutcome(signal_observed=False, output="ran, exit 0", exit_code=0)
        return ExploitOutcome(signal_observed=True, output=f"signal: {success_signal}", exit_code=0)


class FakeRouter(PivotRouter):
    """Routes named internal hosts to fixed endpoints; a host in ``down`` fails to pivot.

    Stands in for the live SSH router: ``endpoint`` returns the internal address the foothold
    would forward to (which the mock probe/runner then accept), or raises
    :class:`PivotError` for a host whose foothold is unreachable. Records the open/close lifecycle.
    """

    def __init__(self, endpoints, *, down=frozenset()):
        self._endpoints = dict(endpoints)
        self._down = set(down)
        self.opened = False
        self.closed = False

    def open(self) -> None:
        self.opened = True

    def close(self) -> None:
        self.closed = True

    def is_pivoted(self, host: str) -> bool:
        return host in self._endpoints or host in self._down

    def endpoint(self, host: str, port: int) -> Endpoint:
        if host in self._down:
            raise PivotError(f"SSH pivot to the foothold for '{host}' could not be established")
        return Endpoint(self._endpoints[host], port)


def _agent(probe: ReachabilityProbe, runner: ExploitRunner, **kw) -> EvaluationAgent:
    # No real sleeping; pin the clock for a stable evaluated_at.
    return EvaluationAgent(
        ModuleLibraryProvider(),
        probe,
        runner,
        sleep=lambda _s: None,
        clock=lambda: "2026-06-22T00:00:00+00:00",
        **kw,
    )


# --------------------------------------------------------------------------- #
# PASS                                                                         #
# --------------------------------------------------------------------------- #
def test_pass_full_chain() -> None:
    scenario = _scenario()
    agent = _agent(MockProbe(), MockRunner())
    result = agent.evaluate(scenario, _manifest(scenario))

    assert result.status == "valid"
    assert result.feedback == []
    assert result.deployed_stack == scenario.scenario_id
    assert result.evaluated_at == "2026-06-22T00:00:00+00:00"
    # Every exploit step reached its signal, and the objective is recorded as proven.
    assert any("objective tokens reached" in e for e in result.evidence)
    passes = [e for e in result.evidence if e.startswith("[PASS]")]
    assert len(passes) >= 4  # four exploit steps in the example chain


# --------------------------------------------------------------------------- #
# FAIL — unreachable host                                                      #
# --------------------------------------------------------------------------- #
def test_fail_unreachable_host() -> None:
    scenario = _scenario()
    # web1 is reached by its floating IP (per the manifest); take it down.
    agent = _agent(MockProbe(down={"203.0.113.10"}), MockRunner())
    result = agent.evaluate(scenario, _manifest(scenario))

    assert result.status == "invalid"
    assert any("is unreachable" in f for f in result.feedback)
    # The first attack step targets the unreachable host and cannot run.
    assert any("failed the reachability check" in f for f in result.feedback)


# --------------------------------------------------------------------------- #
# FAIL — service never becomes ready (readiness gate exhausts its retries)     #
# --------------------------------------------------------------------------- #
def test_fail_service_never_ready() -> None:
    scenario = _scenario()
    # Host is up (host discovery passes) but the exploit's port stays closed: a deploy-time
    # service failure, distinct from "ran but not exploitable".
    probe = MockProbe(closed={("203.0.113.10", 80)})
    runner = MockRunner()
    agent = _agent(probe, runner, max_attempts=3)
    result = agent.evaluate(scenario, _manifest(scenario))

    assert result.status == "invalid"
    assert any("not reachable" in f for f in result.feedback)
    # The exploit must never have been dispatched — the readiness gate blocked it.
    assert (("203.0.113.10", 80)) not in runner.calls


# --------------------------------------------------------------------------- #
# FAIL — exploit runs but the success_signal is never observed                 #
# --------------------------------------------------------------------------- #
def test_fail_success_signal_not_observed() -> None:
    scenario = _scenario()
    # Apache port is open and the runner exits 0 — but the success_signal is absent. A PASS that
    # trusted the exit code would wrongly accept this; the agent must FAIL it.
    runner = MockRunner(non_exploitable={("203.0.113.10", 80)})
    agent = _agent(MockProbe(), runner, max_attempts=3)
    result = agent.evaluate(scenario, _manifest(scenario))

    assert result.status == "invalid"
    assert any("success_signal was not observed" in f for f in result.feedback)
    # It was retried the full budget before being declared non-exploitable.
    assert runner.calls.count(("203.0.113.10", 80)) == 3


# --------------------------------------------------------------------------- #
# FAIL — broken chaining (a step requires a capability no prior step granted)  #
# --------------------------------------------------------------------------- #
def test_fail_broken_chain() -> None:
    scenario = _scenario()
    # Demand domain_admin at step 2 (the credential harvest), which only later steps grant.
    creds = next(v for v in scenario.vulnerabilities if v.id == "v_creds")
    creds.requires = ["domain_admin"]
    agent = _agent(MockProbe(), MockRunner())
    result = agent.evaluate(scenario, _manifest(scenario))

    assert result.status == "invalid"
    assert any("requires domain_admin" in f and "no prior step granted" in f for f in result.feedback)
    # Once the chain breaks, later steps are skipped rather than reported as passing.
    assert any("chain already broken" in e for e in result.evidence)


# --------------------------------------------------------------------------- #
# FAIL — chain runs but the objective token is never reached                   #
# --------------------------------------------------------------------------- #
def test_fail_objective_unreached() -> None:
    scenario = _scenario()
    # Keep a single step that grants only user_shell_on, but claim a domain_admin objective.
    foothold = next(v for v in scenario.vulnerabilities if v.id == "v_foothold")
    path = scenario.attack_paths[0]
    path.steps = [next(s for s in path.steps if s.order == 1)]
    path.objective = "obtain domain_admin on the domain"
    path.success_criteria = ["domain_admin obtained"]
    scenario.vulnerabilities = [foothold]

    agent = _agent(MockProbe(), MockRunner())
    result = agent.evaluate(scenario, _manifest(scenario))

    assert result.status == "invalid"
    assert any("never reached its objective" in f and "domain_admin" in f for f in result.feedback)


# --------------------------------------------------------------------------- #
# Port remap — the local docker-compose backend publishes on a dynamic host port#
# --------------------------------------------------------------------------- #
def test_manifest_port_map_remaps_probe_and_exploit() -> None:
    scenario = _scenario()
    manifest = _manifest(scenario)
    # The local backend republished web1's Apache (port 80) on a dynamic host port and recorded it.
    manifest["hosts"]["web1"]["port_map"] = {"80": 18080}

    runner = MockRunner()
    agent = _agent(MockProbe(), runner)
    result = agent.evaluate(scenario, manifest)

    assert result.status == "valid"
    # The foothold exploit was dispatched against the remapped port, never the declared one.
    assert ("203.0.113.10", 18080) in runner.calls
    assert ("203.0.113.10", 80) not in runner.calls


# --------------------------------------------------------------------------- #
# The default success-signal matcher (used by the live runner)                 #
# --------------------------------------------------------------------------- #
def test_default_signal_matcher() -> None:
    match = SubprocessExploitRunner.default_matcher
    signal = "krbtgt NTLM hash dumped from the domain controller"
    assert match(signal, "...[+] krbtgt NTLM hash extracted from the domain controller...")
    assert not match(signal, "authentication failed; access denied")
    assert not match(signal, "")  # no output is never a pass


# --------------------------------------------------------------------------- #
# Closed loop — FAIL feedback routes back into the Creation Agent              #
# --------------------------------------------------------------------------- #
class _FakeMessages:
    def __init__(self, payload: str, sink: dict) -> None:
        self._payload = payload
        self._sink = sink

    def create(self, *, model, max_tokens, system, messages):
        self._sink["system"] = system
        self._sink["messages"] = messages
        block = SimpleNamespace(type="text", text=self._payload)
        return SimpleNamespace(content=[block])


class _FakeClient:
    def __init__(self, payload: str, sink: dict) -> None:
        self.messages = _FakeMessages(payload, sink)


def test_fail_feedback_routes_to_creation_agent() -> None:
    from pipeline.agents.scenario_creation import ScenarioCreationAgent

    scenario = _scenario()
    # Produce a real FAIL with concrete feedback.
    fail = _agent(MockProbe(down={"203.0.113.10"}), MockRunner()).evaluate(
        scenario, _manifest(scenario)
    )
    assert fail.feedback

    sink: dict = {}
    client = _FakeClient(scenario.model_dump_json(), sink)
    agent = ScenarioCreationAgent(
        ModuleLibraryProvider(), client=client, max_repair_attempts=1
    )
    # Feed the Evaluation Agent's findings straight back through the documented channel.
    agent.create(scenario.request, feedback=fail.feedback)

    prompt = sink["messages"][0]["content"]
    assert "Feedback from a previous attempt or the Evaluation Agent" in prompt
    for line in fail.feedback:
        assert line in prompt


# --------------------------------------------------------------------------- #
# Pivot routing — an internal host is reached through the foothold             #
# --------------------------------------------------------------------------- #
def test_pivoted_host_routed_through_foothold() -> None:
    scenario = _pivot_scenario()
    # app1 has no floating IP; the router forwards to its internal address through web1.
    router = FakeRouter({"app1": "10.0.6.20"})
    runner = MockRunner()
    agent = _agent(MockProbe(), runner, router=router)
    result = agent.evaluate(scenario, _pivot_manifest())

    assert result.status == "valid"
    # The foothold was exploited on its floating IP; the internal Jenkins host was reached at its
    # internal endpoint via the pivot, never addressed directly.
    assert ("203.0.113.10", 80) in runner.calls
    assert ("10.0.6.20", 8080) in runner.calls
    assert any("via pivot" in e for e in result.evidence)
    # The router's forwards were opened and torn down exactly once around the evaluation.
    assert router.opened and router.closed


def test_pivot_foothold_unreachable() -> None:
    scenario = _pivot_scenario()
    # The foothold transport to app1 cannot be established: a distinct, actionable failure.
    router = FakeRouter({}, down={"app1"})
    agent = _agent(MockProbe(), MockRunner(), router=router)
    result = agent.evaluate(scenario, _pivot_manifest())

    assert result.status == "invalid"
    assert any("pivot foothold" in f for f in result.feedback)
    # Even on failure, the router is always torn down.
    assert router.closed


def run() -> None:
    test_pass_full_chain()
    test_fail_unreachable_host()
    test_fail_service_never_ready()
    test_fail_success_signal_not_observed()
    test_fail_broken_chain()
    test_fail_objective_unreached()
    test_manifest_port_map_remaps_probe_and_exploit()
    test_pivoted_host_routed_through_foothold()
    test_pivot_foothold_unreachable()
    test_default_signal_matcher()
    test_fail_feedback_routes_to_creation_agent()
    print(
        "OK: evaluation agent confirms reachability, runs exploits under the readiness-gate + "
        "retry + success_signal policy, verifies live chaining, emits a ValidationResult, and "
        "routes FAIL feedback back to the Creation Agent."
    )


if __name__ == "__main__":
    run()
