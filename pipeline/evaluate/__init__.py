"""Evaluation Agent (Stage 3).

Proves a deployed scenario works as intended: nmap reachability checks, then for each attack
step it runs the referenced module's ``ground_truth_exploit``, asserts the ``success_signal``,
and confirms the chaining model — a step's ``requires`` must be satisfied by the attacker
state accumulated from prior steps' ``grants`` — until the objective is reached. A pass writes
the bundle to the Validated-Scenario Corpus ([`pipeline.corpus`][pipeline.corpus]); a failure
feeds actionable findings back to the Scenario Creation Agent via its ``feedback=...`` channel.

[`EvaluationAgent`][pipeline.evaluate.agent.EvaluationAgent] drives two injectable seams — a
[`ReachabilityProbe`][pipeline.evaluate.runners.ReachabilityProbe] (nmap) and an
[`ExploitRunner`][pipeline.evaluate.runners.ExploitRunner] — so it runs offline against mocked
runners in unit tests and live for the real proof. The live implementations are
[`NmapProbe`][pipeline.evaluate.runners.NmapProbe] and
[`SubprocessExploitRunner`][pipeline.evaluate.runners.SubprocessExploitRunner].
"""

from pipeline.evaluate.agent import EvaluationAgent, StepEvidence, evaluate_scenario
from pipeline.evaluate.pivot import Endpoint, PivotError, PivotRouter, SSHPivotRouter
from pipeline.evaluate.runners import (
    ExploitOutcome,
    ExploitRunner,
    NmapProbe,
    PortStatus,
    ReachabilityProbe,
    SubprocessExploitRunner,
)

__all__ = [
    "EvaluationAgent",
    "StepEvidence",
    "evaluate_scenario",
    "ReachabilityProbe",
    "NmapProbe",
    "PortStatus",
    "ExploitRunner",
    "ExploitOutcome",
    "SubprocessExploitRunner",
    "Endpoint",
    "PivotError",
    "PivotRouter",
    "SSHPivotRouter",
]
