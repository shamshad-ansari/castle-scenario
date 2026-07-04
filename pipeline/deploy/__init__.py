"""Deployment Agent (Stage 2).

A deterministic translator (code, not an LLM) that turns the abstract Scenario spec into the
concrete artifacts ``castle-vm`` consumes: a Heat template, the cloud-config selection
(``gradle.properties``), and a per-vulnerability deploy artifact chosen by
``deploy_method.kind`` (Vulhub compose, native castle role, or pinned image). It also emits a
deployment manifest that hands the stack name and a host->floating-IP map placeholder to the
Evaluation Agent.

The agent enforces two rules before emitting anything:

- A host either joins the domain **or** runs containers, never both. Domain join rewrites a
  host's DNS to the AD controllers, which do not forward upstream, so a container that needs a
  deploy-time pull would silently break on a domain-joined host.
- ``image_version`` deploy methods are rejected in the proof-of-concept set. Custom images are
  the expensive path; a container or an Ansible role expresses the same vulnerability far more
  cheaply.

The agent never talks to OpenStack. It produces files the existing gradle/OpenStack flow
consumes, and writes them to a working output area that is never pushed.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from pipeline.deploy.openstack import (
    CastleVmDeployer,
    DeployResult,
    FloatingIpResolver,
    LiveDeployError,
    OpenStackCliFloatingIpResolver,
    deploy_to_openstack,
)
from pipeline.deploy.seeding import (
    AddressResolver,
    OpenStackAddressResolver,
    SeedError,
    SeedResult,
    ServiceSeeder,
    seed_services,
)
from pipeline.deploy.local import (
    LocalComposeDeployer,
    LocalComposeError,
    LocalDeployResult,
    LocalServiceOutcome,
    deploy_locally,
)
from pipeline.deploy.cloudinit import vulhub_user_data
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
    # Live deploy (castle-vm wrapper + floating-IP capture).
    "CastleVmDeployer",
    "DeployResult",
    "FloatingIpResolver",
    "OpenStackCliFloatingIpResolver",
    "LiveDeployError",
    "deploy_to_openstack",
    # Post-deploy service seeding (vulhub docker compose up on each host).
    "ServiceSeeder",
    "SeedResult",
    "SeedError",
    "AddressResolver",
    "OpenStackAddressResolver",
    "seed_services",
    # Local docker-compose backend (vulhub docker compose up on this machine).
    "LocalComposeDeployer",
    "LocalDeployResult",
    "LocalServiceOutcome",
    "LocalComposeError",
    "deploy_locally",
    # Cloud-init user_data (vulhub docker compose up as part of each VM's own boot).
    "vulhub_user_data",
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

    Carries a clear message rather than emitting something that would silently break at
    deploy time (a banned deploy method, or a host that both joins the domain and runs
    containers).
    """


@dataclass
class ModuleArtifact:
    """The concrete deploy artifact for one placed vulnerability.

    ``kind`` mirrors the module's ``deploy_method.kind``; the populated fields depend on it:

    - ``vulhub``    -> ``compose_path`` (a docker-compose.yml dropped on ``host``) and
                       ``vulhub_dir`` (the source Vulhub directory).
    - ``castle_role`` -> ``role`` (the Ansible role/playbook assigned to ``host``).
    """

    vuln_id: str
    module_id: str
    host: str
    kind: str
    role: Optional[str] = None
    vulhub_dir: Optional[str] = None
    compose_path: Optional[str] = None

    def to_dict(self) -> dict:
        data = {
            "vuln_id": self.vuln_id,
            "module_id": self.module_id,
            "host": self.host,
            "kind": self.kind,
        }
        if self.role is not None:
            data["role"] = self.role
        if self.vulhub_dir is not None:
            data["vulhub_dir"] = self.vulhub_dir
        if self.compose_path is not None:
            data["compose_path"] = self.compose_path
        return data


@dataclass
class DeploymentPlan:
    """Everything the deterministic translation produced, in memory.

    ``write`` serializes the plan to the working output area; the manifest it emits is the
    handoff to the Evaluation Agent (stack name + host->floating-IP placeholders).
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
        """The deployment manifest consumed by Stage 3."""
        return {
            "scenario_id": self.scenario_id,
            "stack_name": self.stack_name,
            "base_template": self.base_template,
            "cloud_config": self.cloud_config,
            "hosts": self._manifest_hosts(),
            "module_artifacts": [a.to_dict() for a in self.module_artifacts],
        }

    def _manifest_hosts(self) -> Dict[str, dict]:
        """Per-host routing facts for Stage 3: floating IP, internal IP, and pivot foothold.

        Directly reachable hosts carry a ``floating_ip``; internal hosts carry a ``pivot`` naming
        the foothold they are reached through. Both carry an ``internal_ip`` (a placeholder until
        the live deploy resolves it), which the pivot forward targets.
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
        return (
            f"templateName={self.base_template}\n"
            f"cloudConfigName={self.cloud_config}\n"
        )

    def write(self, out_dir: Path) -> Dict[str, Path]:
        """Write all artifacts under ``out_dir`` and return a map of artifact name -> path."""
        root = Path(out_dir) / self.scenario_id
        heat_dir = root / "Config" / "heat"
        compose_dir = root / "compose"
        heat_dir.mkdir(parents=True, exist_ok=True)
        compose_dir.mkdir(parents=True, exist_ok=True)

        written: Dict[str, Path] = {}

        heat_path = heat_dir / f"{self.base_template}.yaml"
        heat_path.write_text(_dump_yaml(self.heat), encoding="utf-8")
        written["heat"] = heat_path

        gradle_path = root / "gradle.properties"
        gradle_path.write_text(self.gradle_properties(), encoding="utf-8")
        written["gradle_properties"] = gradle_path

        # Per-module Vulhub composes are dropped as standalone placeholders the docker role
        # picks up. The compose body itself is sourced from the Vulhub directory at deploy
        # time; here we record the intent and the on-host destination.
        for artifact in self.module_artifacts:
            if artifact.kind == "vulhub":
                compose_path = compose_dir / f"{artifact.host}.{_safe(artifact.vuln_id)}.yml"
                compose_path.write_text(_compose_placeholder(artifact), encoding="utf-8")
                artifact.compose_path = str(compose_path)
                written[f"compose:{artifact.vuln_id}"] = compose_path

        manifest_path = root / "deployment_manifest.json"
        manifest_path.write_text(
            json.dumps(self.manifest(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        written["manifest"] = manifest_path

        return written


class DeploymentAgent:
    """Deterministic Scenario -> deployment-artifacts translator.

    ``poc_mode`` (the default) bans ``image_version`` deploy methods, matching the
    proof-of-concept policy. Construct with a module library so per-vulnerability deploy
    methods can be resolved by ``module_id``.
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
        self._inject_cloud_init(heat, artifacts)
        stack_name = scenario.scenario_id

        # Floating/internal IPs are placeholders until the stack is actually created; the manifest
        # hands the host list to the Evaluation Agent, which fills the addresses post-deploy. Every
        # host with no floating IP is reached through the foothold (the pivot), so record that edge
        # now while the topology is in hand.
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

    @staticmethod
    def _foothold(hosts) -> Optional[str]:
        """The host internal segments are pivoted through: the internet-facing master.

        The foothold is a host with a floating IP — preferring the ``master`` when one is flagged,
        else the first floating host. ``None`` when no host is externally reachable (nothing to
        pivot through), in which case internal hosts carry no ``pivot`` and are addressed directly.
        """
        floating = [h for h in hosts if h.floating_ip]
        if not floating:
            return None
        masters = [h for h in floating if getattr(h, "master", False)]
        return (masters[0] if masters else floating[0]).name

    def deploy(
        self, scenario: Scenario, out_dir: Path | str = DEFAULT_OUTPUT_DIR
    ) -> Dict[str, Path]:
        """Plan the scenario and write its artifacts to the working output area."""
        return self.plan(scenario).write(Path(out_dir))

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
        if kind == "vulhub":
            return ModuleArtifact(
                vuln_id=vuln_id,
                module_id=module.module_id,
                host=host,
                kind="vulhub",
                vulhub_dir=ref,
            )
        if kind == "castle_role":
            return ModuleArtifact(
                vuln_id=vuln_id,
                module_id=module.module_id,
                host=host,
                kind="castle_role",
                role=ref,
            )
        if kind == "image_version":
            if self.poc_mode:
                raise DeploymentError(
                    f"module '{module.module_id}' uses an 'image_version' deploy method, which "
                    "is banned in POC mode. Express the vulnerability with a vulhub container or "
                    "a castle role instead."
                )
            return ModuleArtifact(
                vuln_id=vuln_id,
                module_id=module.module_id,
                host=host,
                kind="image_version",
            )
        raise DeploymentError(
            f"module '{module.module_id}' has an unknown deploy method kind '{kind}'"
        )

    # -- cloud-init injection ---------------------------------------------- #
    def _inject_cloud_init(self, heat: dict, artifacts: List[ModuleArtifact]) -> None:
        """Attach a boot script to every Vulhub foothold host in the Heat ``hosts`` stanza.

        Each Vulhub module becomes a per-host ``user_data`` that brings its container up as part
        of the VM's own boot, so no out-of-band SSH seeding is needed. Only one Vulhub module may
        sit on a host: a second would overwrite the first's ``user_data`` and both composes would
        collide on the same container port, so a duplicate is a hard error, not a silent clobber.
        """
        hosts = heat.get("hosts", {})
        seen: Dict[str, str] = {}
        for artifact in artifacts:
            if artifact.kind != "vulhub" or not artifact.vulhub_dir:
                continue
            if artifact.host in seen:
                raise DeploymentError(
                    f"host '{artifact.host}' carries two vulhub modules "
                    f"('{seen[artifact.host]}' and '{artifact.module_id}'); one Vulhub module "
                    "per foothold host is required, since both would bind the same container port "
                    "and the second's cloud-init boot script would overwrite the first's. Place "
                    "the second vulnerability on its own host."
                )
            seen[artifact.host] = artifact.module_id
            entry = hosts.get(artifact.host)
            if entry is None:  # topology and placement disagree; nothing to attach to
                continue
            module = self._resolve_module(artifact.module_id)
            entry["user_data"] = vulhub_user_data(artifact.vulhub_dir, module.port)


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
def _compose_placeholder(artifact: ModuleArtifact) -> str:
    """A docker-compose placeholder recording the Vulhub source for the docker role.

    Images must already be present on the host when the docker role runs ``compose up``;
    deployed hosts have no internet egress. castle-vm achieves this by saving each image to a
    tarball on the control machine and baking it into the VM image, where it is loaded with
    ``docker image load`` at image-build time. The on-host compose must therefore reference the
    exact pre-loaded image tags: no ``build:`` stanzas and no floating tags, both of which would
    trigger a deploy-time pull.
    """
    return (
        "# Generated by the Deployment Agent. The docker role brings this up on the host.\n"
        f"# Source: Vulhub {artifact.vulhub_dir} (module {artifact.module_id}).\n"
        f"# Copy the compose from the Vulhub directory '{artifact.vulhub_dir}' here, pinned to\n"
        "# the exact image tags pre-saved and baked into the VM image (docker save -> docker\n"
        "# image load). No 'build:' stanzas, no floating tags: deployed hosts cannot pull.\n"
        f"x-vulhub-source: {artifact.vulhub_dir}\n"
    )


def _safe(value: str) -> str:
    """Make a string safe for use as a filename component."""
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in value)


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
