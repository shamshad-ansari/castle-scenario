"""Evaluation Agent (Stage 3) — turns a deployed scenario into a real ``valid`` claim.

The flow mirrors ``castle-vm``'s discover -> dispatch -> collect:

1. **Discover (infra validation).** An nmap reachability pass over the deployment manifest:
   every asset's backing host must be up and every asset service port reachable. A host that
   is down or a service that never answers is a deployment failure, reported as feedback.
2. **Dispatch (attack-path validation).** For each attack step that exploits a vulnerability,
   run the referenced module's ``ground_truth_exploit`` under the determinism policy: a
   readiness gate before each attempt, bounded retry with backoff to tell "not up yet" from
   "not exploitable", and a PASS only when the module's ``success_signal`` is observed —
   never on exit code alone.
3. **Collect (chaining + objective).** A step is allowed only when its ``requires`` are
   already satisfied by capabilities *observed* to be granted by prior successful steps
   (the same closed-token model the static validator uses, but over live evidence). The path
   passes only if it reaches its objective tokens with the chain intact end to end.

The agent emits a [`ValidationResult`][pipeline.schema.models.ValidationResult]: ``valid``
with per-step evidence, or ``invalid`` with actionable feedback. That feedback list is the
closed-loop channel — pass it straight back into
[`ScenarioCreationAgent.create`][pipeline.agents.scenario_creation.ScenarioCreationAgent.create]
as ``feedback=...`` to regenerate.

All live I/O is behind [`ReachabilityProbe`][pipeline.evaluate.runners.ReachabilityProbe] and
[`ExploitRunner`][pipeline.evaluate.runners.ExploitRunner], so the agent runs offline against
mocked runners in unit tests and live for the real proof.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Set

from pipeline.modules.base import ModuleProvider, ModuleRecord
from pipeline.schema.models import AttackPath, Scenario, ValidationResult, Vulnerability
from pipeline.validate import objective_tokens, state_satisfies
from pipeline.evaluate.pivot import PivotError, PivotRouter
from pipeline.evaluate.runners import ExploitRunner, ReachabilityProbe

__all__ = ["StepEvidence", "EvaluationAgent", "evaluate_scenario"]


@dataclass
class StepEvidence:
    """A single observation collected during evaluation, rendered into the result's evidence."""

    path_id: str
    label: str
    status: str  # "pass" | "fail" | "skip"
    detail: str

    def render(self) -> str:
        return f"[{self.status.upper()}] {self.path_id}/{self.label}: {self.detail}"


@dataclass
class _PathOutcome:
    evidence: List[StepEvidence] = field(default_factory=list)
    feedback: List[str] = field(default_factory=list)


class EvaluationAgent:
    """Validates a deployed scenario against its live deployment.

    Inject a [`ReachabilityProbe`][pipeline.evaluate.runners.ReachabilityProbe] and an
    [`ExploitRunner`][pipeline.evaluate.runners.ExploitRunner] (mocks offline, live tooling for
    the real proof). An optional [`PivotRouter`][pipeline.evaluate.pivot.PivotRouter] routes the
    probe and runner to internal hosts through a foothold (an SSH forward live, a fake offline);
    without one, every host is addressed directly, as before. ``max_attempts`` / ``backoff`` set
    the determinism policy's retry budget; ``sleep`` and ``clock`` are injectable so tests neither
    wait nor depend on wall-clock time.
    """

    def __init__(
        self,
        library: ModuleProvider,
        probe: ReachabilityProbe,
        runner: ExploitRunner,
        *,
        router: Optional[PivotRouter] = None,
        max_attempts: int = 3,
        backoff: float = 0.5,
        sleep: Callable[[float], None] = time.sleep,
        clock: Optional[Callable[[], str]] = None,
    ) -> None:
        self.library = library
        self.probe = probe
        self.runner = runner
        self.router = router
        self.max_attempts = max_attempts
        self.backoff = backoff
        self._sleep = sleep
        self._clock = clock

    # -- public API -------------------------------------------------------- #
    def evaluate(
        self, scenario: Scenario, manifest: dict, *, attempts: int = 1
    ) -> ValidationResult:
        """Evaluate ``scenario`` against the deployment described by ``manifest``.

        ``manifest`` is the dict produced by the Deployment Agent
        ([`DeploymentPlan.manifest`][pipeline.deploy.DeploymentPlan.manifest]); its
        ``hosts`` map supplies floating-IP addresses for externally reachable hosts.
        """
        addresses = self._addresses(scenario, manifest)
        port_maps = self._port_maps(manifest)
        host_by_asset = {a.id: a.host for a in scenario.assets}
        vuln_by_id = {v.id: v for v in scenario.vulnerabilities}

        evidence: List[StepEvidence] = []
        feedback: List[str] = []

        # The pivot router may hold SSH forwards open for the duration of the evaluation; tear
        # them down once, regardless of how the run ends.
        if self.router is not None:
            self.router.open()
        try:
            reachable = self._discover(scenario, addresses, port_maps, evidence, feedback)

            for path in scenario.attack_paths:
                outcome = self._dispatch_path(
                    path, vuln_by_id, host_by_asset, addresses, port_maps, reachable
                )
                evidence.extend(outcome.evidence)
                feedback.extend(outcome.feedback)
        finally:
            if self.router is not None:
                self.router.close()

        status = "valid" if not feedback else "invalid"
        return ValidationResult(
            status=status,
            attempts=attempts,
            deployed_stack=manifest.get("stack_name"),
            evidence=[e.render() for e in evidence],
            feedback=feedback,
            evaluated_at=self._timestamp(),
        )

    # -- discover (infra reachability) ------------------------------------- #
    def _discover(
        self,
        scenario: Scenario,
        addresses: Dict[str, str],
        port_maps: Dict[str, Dict[int, int]],
        evidence: List[StepEvidence],
        feedback: List[str],
    ) -> Set[str]:
        """nmap reachability over the manifest; return the set of fully reachable host names.

        A host counts as reachable only if it is up *and* every service its assets expose
        answers. Anything short of that is recorded as feedback and excluded, so attack steps
        that target it are reported as a clear "unreachable" failure rather than a noisy
        exploit error.
        """
        reachable: Set[str] = set()
        for asset in scenario.assets:
            host = asset.host
            address = addresses.get(host, host)
            pivoted = self.router is not None and self.router.is_pivoted(host)

            # A directly reachable host is confirmed alive by ICMP host discovery. A pivoted host
            # sits on an internal segment with no such path; its reachability is proven instead by
            # the forwarded service scans below (a dead foothold surfaces there as a PivotError).
            if not pivoted and not self.probe.host_up(address):
                feedback.append(
                    f"host '{host}' (asset '{asset.id}', address '{address}') is unreachable: "
                    "nmap host discovery found it down — the stack may have failed to deploy."
                )
                evidence.append(
                    StepEvidence("infra", host, "fail", f"host down at {address}")
                )
                continue

            host_ok = True
            for service in asset.services:
                port = service.port
                try:
                    scan_addr, scan_port = self._endpoint(host, port, addresses, port_maps)
                except PivotError as exc:
                    host_ok = False
                    feedback.append(
                        f"host '{host}' (asset '{asset.id}') could not be reached through its "
                        f"pivot foothold: {exc}"
                    )
                    evidence.append(
                        StepEvidence("infra", host, "fail", "pivot foothold unreachable")
                    )
                    break
                status = self.probe.scan_port(scan_addr, scan_port)
                via = " via pivot" if pivoted else ""
                if status.open:
                    evidence.append(
                        StepEvidence(
                            "infra",
                            f"{host}:{port}",
                            "pass",
                            f"service '{service.name}' reachable{via}"
                            + (f" ({status.service})" if status.service else ""),
                        )
                    )
                else:
                    host_ok = False
                    feedback.append(
                        f"service '{service.name}' (port {port}) on host '{host}' is not "
                        f"reachable{via}: nmap reports the port closed/filtered at {scan_addr}."
                    )
                    evidence.append(
                        StepEvidence(
                            "infra", f"{host}:{port}", "fail", f"port {port} closed"
                        )
                    )
            if host_ok:
                reachable.add(host)
        return reachable

    # -- dispatch + collect (attack path) ---------------------------------- #
    def _dispatch_path(
        self,
        path: AttackPath,
        vuln_by_id: Dict[str, Vulnerability],
        host_by_asset: Dict[str, str],
        addresses: Dict[str, str],
        port_maps: Dict[str, Dict[int, int]],
        reachable: Set[str],
    ) -> _PathOutcome:
        out = _PathOutcome()
        # The attacker starts outside the network: only external reachability is assumed.
        state: Set[str] = {"network_reachable"}
        chain_broken = False

        for step in sorted(path.steps, key=lambda s: s.order):
            label = f"step{step.order}"

            if step.vulnerability_id is None:
                out.evidence.append(
                    StepEvidence(path.id, label, "skip", f"movement/recon: {step.technique}")
                )
                continue

            vuln = vuln_by_id.get(step.vulnerability_id)
            if vuln is None:  # contract validation should have caught this; stay defensive.
                out.feedback.append(
                    f"attack path '{path.id}' step {step.order} references unknown "
                    f"vulnerability '{step.vulnerability_id}'."
                )
                out.evidence.append(
                    StepEvidence(path.id, label, "fail", "unknown vulnerability reference")
                )
                chain_broken = True
                continue

            if chain_broken:
                out.evidence.append(
                    StepEvidence(
                        path.id, label, "skip", "earlier step failed; chain already broken"
                    )
                )
                continue

            # Chaining over live evidence: every required capability must already be in the
            # state accumulated from prior steps' *observed* grants.
            unmet = [t for t in vuln.requires if not state_satisfies(t, state)]
            if unmet:
                out.feedback.append(
                    f"attack path '{path.id}' step {step.order} (vuln '{vuln.id}') requires "
                    f"{', '.join(sorted(unmet))}, which no prior step granted (observed state: "
                    f"{', '.join(sorted(state)) or 'empty'}). The chain is broken before this step."
                )
                out.evidence.append(
                    StepEvidence(path.id, label, "fail", f"unmet precondition: {', '.join(unmet)}")
                )
                chain_broken = True
                continue

            host = host_by_asset.get(vuln.asset_id, "")
            if host not in reachable:
                out.feedback.append(
                    f"attack path '{path.id}' step {step.order} targets host '{host}' "
                    f"(asset '{vuln.asset_id}'), which failed the reachability check; its "
                    f"exploit cannot run."
                )
                out.evidence.append(
                    StepEvidence(path.id, label, "fail", f"target host '{host}' unreachable")
                )
                chain_broken = True
                continue

            module = self.library.get(vuln.module_id)
            if module is None:
                out.feedback.append(
                    f"attack path '{path.id}' step {step.order} uses module "
                    f"'{vuln.module_id}', which is not in the library."
                )
                out.evidence.append(
                    StepEvidence(path.id, label, "fail", f"missing module '{vuln.module_id}'")
                )
                chain_broken = True
                continue

            try:
                address, port = self._endpoint(host, module.port, addresses, port_maps)
            except PivotError as exc:
                out.feedback.append(
                    f"attack path '{path.id}' step {step.order}: host '{host}' could not be "
                    f"reached through its pivot foothold to run '{module.module_id}': {exc}"
                )
                out.evidence.append(
                    StepEvidence(path.id, label, "fail", "pivot foothold unreachable")
                )
                chain_broken = True
                continue
            result = self._run_exploit(module, address, port)
            if result.signal_observed:
                # The exploit's effects are real: fold its grants into the observed state.
                state.update(vuln.grants)
                out.evidence.append(
                    StepEvidence(
                        path.id,
                        label,
                        "pass",
                        f"module '{module.module_id}' on {host}:{port} reached its "
                        f"success_signal ({module.success_signal}) in {result.attempts} attempt(s); "
                        f"grants {', '.join(vuln.grants)}",
                    )
                )
            else:
                chain_broken = True
                if not result.ever_ready:
                    out.feedback.append(
                        f"attack path '{path.id}' step {step.order}: service for module "
                        f"'{module.module_id}' on host '{host}' port {port} never became "
                        f"ready after {self.max_attempts} attempt(s); cannot confirm the exploit."
                    )
                    detail = f"port {port} never ready after {result.attempts} attempt(s)"
                else:
                    out.feedback.append(
                        f"attack path '{path.id}' step {step.order}: module "
                        f"'{module.module_id}' ran but its success_signal was not observed "
                        f"({module.success_signal}); the vulnerability is not exploitable as "
                        "modeled."
                    )
                    detail = f"success_signal not observed after {result.attempts} attempt(s)"
                out.evidence.append(StepEvidence(path.id, label, "fail", detail))

        # Objective is proven only when the chain held and the final observed state holds every
        # objective token named by the path.
        wanted = objective_tokens(path.objective, *path.success_criteria)
        if not chain_broken and wanted:
            unreached = [t for t in sorted(wanted) if not state_satisfies(t, state)]
            if unreached:
                out.feedback.append(
                    f"attack path '{path.id}' completed but never reached its objective: the "
                    f"final observed attacker state lacks {', '.join(unreached)}."
                )
                out.evidence.append(
                    StepEvidence(
                        path.id, "objective", "fail", f"unreached: {', '.join(unreached)}"
                    )
                )
            else:
                out.evidence.append(
                    StepEvidence(
                        path.id,
                        "objective",
                        "pass",
                        f"objective tokens reached: {', '.join(sorted(wanted))}",
                    )
                )
        return out

    # -- determinism policy (readiness gate + bounded retry) --------------- #
    def _run_exploit(self, module: ModuleRecord, address: str, port: int) -> "_ExploitResult":
        """Run one module's exploit under the determinism guards.

        Before each attempt a readiness gate (nmap port-open) distinguishes a startup race
        from real non-exploitability. We retry up to ``max_attempts`` with linear backoff and
        accept the step only when the module's ``success_signal`` is observed. ``port`` is the
        module's port after any manifest ``port_map`` remap (e.g. a locally published host port).
        """
        ever_ready = False
        command = _format_command(module.ground_truth_exploit, address, port)
        for attempt in range(1, self.max_attempts + 1):
            if not self.probe.scan_port(address, port).open:
                self._backoff(attempt)
                continue
            ever_ready = True
            outcome = self.runner.run(
                command=command,
                success_signal=module.success_signal,
                host=address,
                port=port,
            )
            if outcome.signal_observed:
                return _ExploitResult(True, ever_ready, attempt)
            self._backoff(attempt)
        return _ExploitResult(False, ever_ready, self.max_attempts)

    def _backoff(self, attempt: int) -> None:
        # Linear backoff; skipped after the final attempt since nothing follows it.
        if attempt < self.max_attempts and self.backoff:
            self._sleep(self.backoff * attempt)

    # -- helpers ----------------------------------------------------------- #
    @staticmethod
    def _port_maps(manifest: dict) -> Dict[str, Dict[int, int]]:
        """host -> {declared_port: actual_port} from the manifest, for ports that were remapped.

        The local docker-compose backend republishes each Vulhub service on a dynamic host port
        and records it here so the agent probes/exploits the port docker actually bound. Absent on
        the OpenStack path, where the service listens on its declared port and no remap applies.
        """
        maps: Dict[str, Dict[int, int]] = {}
        hosts = manifest.get("hosts", {}) if isinstance(manifest, dict) else {}
        for host, entry in hosts.items():
            if not isinstance(entry, dict):
                continue
            raw = entry.get("port_map")
            if not isinstance(raw, dict):
                continue
            coerced: Dict[int, int] = {}
            for key, value in raw.items():
                try:
                    coerced[int(key)] = int(value)
                except (TypeError, ValueError):
                    continue
            if coerced:
                maps[host] = coerced
        return maps

    @staticmethod
    def _port(host: str, port: int, port_maps: Dict[str, Dict[int, int]]) -> int:
        """The port to actually reach for ``host:port`` — remapped if the manifest says so."""
        return port_maps.get(host, {}).get(port, port)

    def _endpoint(
        self,
        host: str,
        port: int,
        addresses: Dict[str, str],
        port_maps: Dict[str, Dict[int, int]],
    ) -> "tuple[str, int]":
        """The concrete ``(address, port)`` to reach for ``host:port``.

        A pivot router, when present and routing this host, returns a loopback endpoint backed by
        a foothold forward (and may raise [`PivotError`][pipeline.evaluate.pivot.PivotError] if the
        foothold is unreachable). Otherwise the host is addressed directly — its floating IP (or
        name) and its declared port after any manifest ``port_map`` remap.
        """
        base_port = self._port(host, port, port_maps)
        if self.router is not None and self.router.is_pivoted(host):
            ep = self.router.endpoint(host, base_port)
            return ep.address, ep.port
        return addresses.get(host, host), base_port

    @staticmethod
    def _addresses(scenario: Scenario, manifest: dict) -> Dict[str, str]:
        """host name -> address. Floating IP when the manifest carries one, else the hostname.

        Internal hosts with no floating IP are reached by name (the probe routes to them via
        the deployment); the mocked probe in tests simply keys on these names.
        """
        addresses: Dict[str, str] = {}
        hosts = manifest.get("hosts", {}) if isinstance(manifest, dict) else {}
        for host in {h.name for h in scenario.topology.hosts}:
            ip = None
            entry = hosts.get(host)
            if isinstance(entry, dict):
                ip = entry.get("floating_ip")
            addresses[host] = ip or host
        return addresses

    def _timestamp(self) -> Optional[str]:
        if self._clock is not None:
            return self._clock()
        try:
            from datetime import datetime, timezone

            return datetime.now(timezone.utc).isoformat()
        except Exception:  # pragma: no cover - defensive
            return None


@dataclass
class _ExploitResult:
    signal_observed: bool
    ever_ready: bool
    attempts: int


def _format_command(template: str, host: str, port: int) -> str:
    """Substitute only ``{host}`` / ``{port}`` into the exploit template.

    Other placeholders (``{user}``, ``{domain}``, ``{wordlist}``, ...) are deployment-specific
    and left intact for the runner/operator to fill, so a stray brace can't raise here.
    """
    return template.replace("{host}", str(host)).replace("{port}", str(port))


def evaluate_scenario(
    scenario: Scenario,
    manifest: dict,
    library: ModuleProvider,
    probe: ReachabilityProbe,
    runner: ExploitRunner,
    *,
    max_attempts: int = 3,
    attempts: int = 1,
) -> ValidationResult:
    """Convenience entry point: build an :class:`EvaluationAgent` and evaluate once."""
    return EvaluationAgent(
        library, probe, runner, max_attempts=max_attempts
    ).evaluate(scenario, manifest, attempts=attempts)
