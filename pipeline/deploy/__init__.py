"""Deployment Agent (Stage 2) — the deterministic Scenario -> deploy-artifacts translator.

A code (not LLM) translator that turns the abstract Scenario spec into the concrete artifacts the
range consumes: a Heat template, the cloud-config selection (``gradle.properties``), a per-module
deploy artifact chosen by ``deploy_method.kind``, and a deployment manifest that hands the stack
name and per-host routing (floating IP / internal IP / pivot) to the Evaluation Agent.

Ported from the ``personal/shamshad-dev`` spine and re-scoped for the native-vulnerability pivot
(ADR 0013). The topology half (``to_heat_dict``, the manifest, the foothold/pivot routing) drops in
unchanged. What changed: the vulhub cloud-init injection the original ended with is gone — native
modules are stood up by :mod:`pipeline.deploy.native`, which runs their ``deploy_native/`` Ansible
roles over SSH and dispatches through the per-kind ``DEPLOY_BUILDERS`` registry. This agent stays
pure and offline: it resolves each placed ``vuln.module_id`` to a :class:`ModuleArtifact` and emits
files; the native backend is what actually shells out.

The corpus -> Dockerfile generator ([`dockerfile_builder`][pipeline.deploy.dockerfile_builder]) is
an unrelated tool that also lives in this package and is untouched.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from pipeline.modules.base import ModuleProvider, ModuleRecord
from pipeline.schema.models import Host, Scenario
from pipeline.topology.catalog import to_heat_dict

__all__ = [
    "DeploymentError",
    "ModuleArtifact",
    "DeploymentPlan",
    "DeploymentAgent",
    "deploy_scenario",
    "DEFAULT_OUTPUT_DIR",
]

#: Default working area for generated artifacts. Lives under ``tmp/`` so it is never pushed.
DEFAULT_OUTPUT_DIR = Path("tmp/deploy")

# Roles that imply a host joins the Active Directory domain (its DNS is rewritten to the DCs).
_DOMAIN_ROLES = frozenset(
    {
        "join_domain",
        "register_in_domain",
        "domain_controller",
        "domain_controller_leader",
        "domain_accounts",
        "root_ca",
        "subordinate_ca",
    }
)

# Roles that imply a host runs Docker containers (needs deploy-time pulls / a registry mirror).
_CONTAINER_ROLES = frozenset({"docker"})


class DeploymentError(Exception):
    """Raised when a scenario cannot be translated into safe, deployable artifacts.

    Carries a clear message rather than emitting something that would silently break at deploy
    time (a banned deploy method, an unresolvable module, or a host that both joins the domain and
    runs containers).
    """


@dataclass
class ModuleArtifact:
    """The concrete deploy artifact for one placed vulnerability.

    ``kind`` mirrors the module's ``deploy_method.kind``; the populated fields depend on it:

    - ``native_service`` / ``native_config`` -> ``role`` (the ``deploy_native/`` Ansible role);
      ``native_service`` also carries the service ``port``.
    - ``castle_role`` -> ``role`` (an existing castle-vm role).
    - ``vulhub`` -> ``vulhub_dir`` (source Vulhub directory).
    """

    vuln_id: str
    module_id: str
    host: str
    kind: str
    role: Optional[str] = None
    port: Optional[int] = None
    vulhub_dir: Optional[str] = None

    def to_dict(self) -> dict:
        data = {
            "vuln_id": self.vuln_id,
            "module_id": self.module_id,
            "host": self.host,
            "kind": self.kind,
        }
        if self.role is not None:
            data["role"] = self.role
        if self.port is not None:
            data["port"] = self.port
        if self.vulhub_dir is not None:
            data["vulhub_dir"] = self.vulhub_dir
        return data


@dataclass
class DeploymentPlan:
    """Everything the deterministic translation produced, in memory.

    ``write`` serializes the plan to the working output area; the manifest it emits is the handoff
    to the Evaluation Agent (stack name, per-host routing, and the placed module artifacts the
    native backend consumes).
    """

    scenario_id: str
    stack_name: str
    base_template: str
    cloud_config: str
    heat: dict
    module_artifacts: List[ModuleArtifact] = field(default_factory=list)
    floating_ips: Dict[str, Optional[str]] = field(default_factory=dict)
    #: Every host's fixed/internal address (placeholders until the live deploy resolves them);
    #: the Evaluation Agent forwards to these through the foothold to reach internal hosts.
    internal_ips: Dict[str, Optional[str]] = field(default_factory=dict)
    #: internal host -> the foothold host it is reached through (the pivot). Empty for hosts that
    #: are directly reachable.
    pivots: Dict[str, str] = field(default_factory=dict)

    def manifest(self) -> dict:
        """The deployment manifest consumed by Stage 3 and the native deploy backend."""
        return {
            "scenario_id": self.scenario_id,
            "stack_name": self.stack_name,
            "base_template": self.base_template,
            "cloud_config": self.cloud_config,
            "hosts": self._manifest_hosts(),
            "module_artifacts": [a.to_dict() for a in self.module_artifacts],
        }

    def _manifest_hosts(self) -> Dict[str, dict]:
        """Per-host routing facts: floating IP, internal IP, and pivot foothold.

        Directly reachable hosts carry a ``floating_ip``; internal hosts carry a ``pivot`` naming
        the foothold they are reached through. Both carry an ``internal_ip`` (a placeholder until
        the live deploy resolves it), which the pivot forward / native inventory targets.
        """
        names = set(self.floating_ips) | set(self.internal_ips) | set(self.pivots)
        hosts: Dict[str, dict] = {}
        for name in sorted(names):
            entry: dict = {}
            if name in self.floating_ips:
                entry["floating_ip"] = self.floating_ips[name]
            if name in self.internal_ips:
                entry["internal_ip"] = self.internal_ips[name]
            if name in self.pivots:
                entry["pivot"] = self.pivots[name]
            hosts[name] = entry
        return hosts

    def gradle_properties(self) -> str:
        """The ``gradle.properties`` body selecting the template and cloud-config."""
        return f"templateName={self.base_template}\ncloudConfigName={self.cloud_config}\n"

    def write(self, out_dir: Path) -> Dict[str, Path]:
        """Write all artifacts under ``out_dir`` and return a map of artifact name -> path."""
        root = Path(out_dir) / self.scenario_id
        heat_dir = root / "Config" / "heat"
        heat_dir.mkdir(parents=True, exist_ok=True)

        written: Dict[str, Path] = {}

        heat_path = heat_dir / f"{self.base_template}.yaml"
        heat_path.write_text(_dump_yaml(self.heat), encoding="utf-8")
        written["heat"] = heat_path

        gradle_path = root / "gradle.properties"
        gradle_path.write_text(self.gradle_properties(), encoding="utf-8")
        written["gradle_properties"] = gradle_path

        manifest_path = root / "deployment_manifest.json"
        manifest_path.write_text(
            json.dumps(self.manifest(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        written["manifest"] = manifest_path

        return written


class DeploymentAgent:
    """Deterministic Scenario -> deployment-artifacts translator.

    ``poc_mode`` (the default) bans ``image_version`` deploy methods, matching the proof-of-concept
    policy. Construct with a module library so per-vulnerability deploy methods can be resolved by
    ``module_id``.
    """

    def __init__(self, library: ModuleProvider, *, poc_mode: bool = True) -> None:
        self.library = library
        self.poc_mode = poc_mode

    # -- public API -------------------------------------------------------- #
    def plan(self, scenario: Scenario) -> DeploymentPlan:
        """Translate a scenario into an in-memory deployment plan.

        Enforces the domain-join / container invariant and the ``image_version`` ban, raising
        :class:`DeploymentError` on a violation rather than emitting broken artifacts.
        """
        self._check_host_invariant(scenario)
        artifacts = self._module_artifacts(scenario)

        heat = to_heat_dict(scenario.topology)
        stack_name = scenario.scenario_id

        # Floating/internal IPs are placeholders until the stack is actually created; the manifest
        # hands the host list to the Evaluation Agent (and the native backend), which fill the
        # addresses post-deploy. Every host with no floating IP is reached through the foothold
        # (the pivot), so record that edge now while the topology is in hand.
        foothold = self._foothold(scenario.topology.hosts)
        floating_ips: Dict[str, Optional[str]] = {
            h.name: None for h in scenario.topology.hosts if h.floating_ip
        }
        internal_ips: Dict[str, Optional[str]] = {h.name: None for h in scenario.topology.hosts}
        pivots: Dict[str, str] = {
            h.name: foothold
            for h in scenario.topology.hosts
            if foothold and not h.floating_ip and h.name != foothold
        }

        return DeploymentPlan(
            scenario_id=scenario.scenario_id,
            stack_name=stack_name,
            base_template=scenario.topology.base_template,
            cloud_config=scenario.topology.cloud_config,
            heat=heat,
            module_artifacts=artifacts,
            floating_ips=floating_ips,
            internal_ips=internal_ips,
            pivots=pivots,
        )

    def deploy(
        self, scenario: Scenario, out_dir: Path | str = DEFAULT_OUTPUT_DIR
    ) -> Dict[str, Path]:
        """Plan the scenario and write its artifacts to the working output area."""
        return self.plan(scenario).write(Path(out_dir))

    @staticmethod
    def _foothold(hosts) -> Optional[str]:
        """The host internal segments are pivoted through: the internet-facing master.

        A host with a floating IP — preferring the ``master`` when one is flagged, else the first
        floating host. ``None`` when no host is externally reachable, in which case internal hosts
        carry no ``pivot`` and are addressed directly.
        """
        floating = [h for h in hosts if h.floating_ip]
        if not floating:
            return None
        masters = [h for h in floating if getattr(h, "master", False)]
        return (masters[0] if masters else floating[0]).name

    # -- invariant + ban --------------------------------------------------- #
    def _check_host_invariant(self, scenario: Scenario) -> None:
        """A host is domain-joined XOR runs containers; flag any violation."""
        container_hosts = self._container_hosts(scenario)
        for host in scenario.topology.hosts:
            domain = host_is_domain_joined(host)
            containers = host.name in container_hosts or host_runs_containers(host)
            if domain and containers:
                raise DeploymentError(
                    f"host '{host.name}' is both domain-joined and running containers; "
                    "domain join rewrites DNS to the AD controllers, which breaks container "
                    "pulls. Split the foothold (containers) and the AD target (domain) onto "
                    "separate hosts."
                )

    def _container_hosts(self, scenario: Scenario) -> set:
        """Hosts that run containers because a vulhub module is placed on them."""
        asset_host = {a.id: a.host for a in scenario.assets}
        hosts: set = set()
        for vuln in scenario.vulnerabilities:
            if not vuln.module_id:
                continue
            module = self._resolve_module(vuln.module_id)
            if module.deploy_method.kind == "vulhub":
                host = asset_host.get(vuln.asset_id)
                if host:
                    hosts.add(host)
        return hosts

    def _resolve_module(self, module_id: str) -> ModuleRecord:
        module = self.library.get(module_id)
        if module is None:
            raise DeploymentError(f"module '{module_id}' not found in the library")
        return module

    # -- per-module artifacts ---------------------------------------------- #
    def _module_artifacts(self, scenario: Scenario) -> List[ModuleArtifact]:
        asset_host = {a.id: a.host for a in scenario.assets}
        artifacts: List[ModuleArtifact] = []
        for vuln in scenario.vulnerabilities:
            if not vuln.module_id:
                # A purely descriptive vuln with no backing library module: nothing to deploy.
                continue
            module = self._resolve_module(vuln.module_id)
            host = asset_host.get(vuln.asset_id)
            if host is None:
                raise DeploymentError(
                    f"vulnerability '{vuln.id}' references asset '{vuln.asset_id}', which has "
                    "no backing host in the topology"
                )
            artifacts.append(self._artifact_for(vuln.id, module, host))
        return artifacts

    def _artifact_for(self, vuln_id: str, module: ModuleRecord, host: str) -> ModuleArtifact:
        kind = module.deploy_method.kind
        ref = module.deploy_method.ref
        if kind in ("native_service", "native_config"):
            return ModuleArtifact(
                vuln_id=vuln_id,
                module_id=module.module_id,
                host=host,
                kind=kind,
                role=ref,
                port=module.port if kind == "native_service" else None,
            )
        if kind == "castle_role":
            return ModuleArtifact(
                vuln_id=vuln_id, module_id=module.module_id, host=host, kind="castle_role", role=ref
            )
        if kind == "vulhub":
            return ModuleArtifact(
                vuln_id=vuln_id,
                module_id=module.module_id,
                host=host,
                kind="vulhub",
                port=module.port,
                vulhub_dir=ref,
            )
        if kind == "image_version":
            if self.poc_mode:
                raise DeploymentError(
                    f"module '{module.module_id}' uses an 'image_version' deploy method, which is "
                    "banned in POC mode. Express the vulnerability with a native role instead."
                )
            return ModuleArtifact(
                vuln_id=vuln_id, module_id=module.module_id, host=host, kind="image_version"
            )
        raise DeploymentError(
            f"module '{module.module_id}' has an unknown deploy method kind '{kind}'"
        )


def deploy_scenario(
    scenario: Scenario,
    library: ModuleProvider,
    out_dir: Path | str = DEFAULT_OUTPUT_DIR,
    *,
    poc_mode: bool = True,
) -> Dict[str, Path]:
    """Convenience entry point: plan and write a scenario's deployment artifacts."""
    return DeploymentAgent(library, poc_mode=poc_mode).deploy(scenario, out_dir)


# --------------------------------------------------------------------------- #
# Host classification                                                          #
# --------------------------------------------------------------------------- #
def host_is_domain_joined(host: Host) -> bool:
    """True when a host's roles place it inside the Active Directory domain."""
    return any(r.name in _DOMAIN_ROLES for r in host.roles)


def host_runs_containers(host: Host) -> bool:
    """True when a host's roles run Docker containers (the ``docker`` role)."""
    return any(r.name in _CONTAINER_ROLES for r in host.roles)


# --------------------------------------------------------------------------- #
# Serialization helpers                                                        #
# --------------------------------------------------------------------------- #
def _dump_yaml(data: dict) -> str:
    """Serialize a dict to YAML, preferring PyYAML and falling back to a minimal dumper.

    The fallback keeps the package dependency-free for the offline path; PyYAML is used when
    present for canonical output.
    """
    try:
        import yaml  # type: ignore

        return yaml.safe_dump(data, default_flow_style=False, sort_keys=True)
    except Exception:
        return _minimal_yaml(data)


def _minimal_yaml(data, indent: int = 0) -> str:
    """A small YAML emitter for plain dict/list/scalar trees (no anchors, no special types)."""
    pad = "  " * indent
    lines: List[str] = []
    if isinstance(data, dict):
        if not data:
            return pad + "{}\n"
        for key in sorted(data, key=str):
            value = data[key]
            if isinstance(value, (dict, list)) and value:
                lines.append(f"{pad}{key}:")
                lines.append(_minimal_yaml(value, indent + 1).rstrip("\n"))
            else:
                lines.append(f"{pad}{key}: {_scalar(value)}")
    elif isinstance(data, list):
        if not data:
            return pad + "[]\n"
        for item in data:
            if isinstance(item, (dict, list)) and item:
                rendered = _minimal_yaml(item, indent + 1).lstrip()
                lines.append(f"{pad}- {rendered.rstrip()}")
            else:
                lines.append(f"{pad}- {_scalar(item)}")
    else:
        return pad + _scalar(data) + "\n"
    return "\n".join(lines) + "\n"


def _scalar(value) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, list) and not value:
        return "[]"
    if isinstance(value, dict) and not value:
        return "{}"
    text = str(value)
    if text == "" or any(c in text for c in ":#{}[],&*!|>'\"%@`") or text.strip() != text:
        return json.dumps(text)
    return text
