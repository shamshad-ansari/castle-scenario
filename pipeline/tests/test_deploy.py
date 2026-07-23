"""Offline tests for the Deployment Agent (Stage 2).

No network / no live OpenStack. Run with:  python -m pipeline.tests.test_deploy
(or under pytest if installed).

Asserts the artifact *shape* for a proof-of-concept scenario: a valid Heat stack via
``to_heat_dict``, the correct per-``deploy_method.kind`` artifact, the ``image_version`` ban in
POC mode, the domain-join XOR containers invariant, and the deployment manifest handed to the
Evaluation Agent.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import List

import pytest

from pipeline.deploy import DeploymentAgent, DeploymentError, deploy_scenario
from pipeline.modules import ModuleLibraryProvider, ModuleProvider, ModuleRecord
from pipeline.schema.models import (
    Asset,
    AttackBehavior,
    Host,
    RoleAssignment,
    Scenario,
    ScenarioRequest,
    Service,
    Subnet,
    Topology,
    Vulnerability,
    VulnerabilityConstraints,
)


def _poc_scenario() -> Scenario:
    """The POC slice: an Apache foothold (vulhub) chaining into ADCS ESC1 (castle_role).

    The web host runs the container (docker role); the CA host joins the domain
    (subordinate_ca role) — the two stay apart, satisfying the invariant.
    """
    topology = Topology(
        base_template="cyberfortress-enterprise",
        hosts=[
            Host(
                name="web1",
                image="server_image",
                flavor="small_flavor",
                subnets=["enterprise"],
                roles=[RoleAssignment(name="docker")],
                floating_ip=True,
            ),
            Host(
                name="ca1",
                image="win2k22",
                flavor="large_flavor",
                subnets=["enterprise"],
                roles=[RoleAssignment(name="subordinate_ca")],
            ),
        ],
        subnets=[Subnet(name="enterprise")],
    )
    assets = [
        Asset(id="web", host="web1", type="web_server", subnet="enterprise",
              services=[Service(name="http", port=80)]),
        Asset(id="ca", host="ca1", type="certificate_authority", subnet="enterprise",
              services=[Service(name="adcs", port=445)]),
    ]
    vulnerabilities = [
        Vulnerability(
            id="v1", asset_id="web", service="http",
            module_id="vulhub:apache:cve-2021-41773",
            classification="known_cve", cwe="CWE-22", cve="CVE-2021-41773",
            description="Apache path traversal -> RCE foothold.", severity="high",
            requires=["network_reachable"], grants=["user_shell_on:web"],
        ),
        Vulnerability(
            id="v2", asset_id="ca", service="adcs",
            module_id="castle_role:adcs:esc1",
            classification="zero_day", cwe="CWE-269", cve="CVE-2099-00001",
            description="ADCS ESC1 misconfiguration -> domain admin.", severity="critical",
            requires=["cert_enrollment"], grants=["domain_admin"],
        ),
    ]
    return Scenario(
        scenario_id="poc1",
        name="Apache foothold to domain admin",
        summary="Apache RCE foothold chaining into an ADCS ESC1 privilege escalation.",
        request=ScenarioRequest(
            raw_request="web RCE leading to domain admin via ADCS",
            difficulty="medium",
            asset_types=["web_server", "certificate_authority"],
            vulnerabilities=VulnerabilityConstraints(total=2, zero_days=1, known_cves=1),
            attack_behavior=AttackBehavior(lateral_movement_required=True),
        ),
        topology=topology,
        assets=assets,
        vulnerabilities=vulnerabilities,
        attack_paths=[],
    )


class _StubLibrary(ModuleProvider):
    """A tiny in-memory library used to inject an ``image_version`` module for the ban test."""

    def __init__(self, records: List[ModuleRecord]) -> None:
        self._by_id = {r.module_id: r for r in records}

    def all(self) -> List[ModuleRecord]:
        return list(self._by_id.values())

    def get(self, module_id: str):
        return self._by_id.get(module_id)


def test_heat_artifact_via_to_heat_dict() -> None:
    scenario = _poc_scenario()
    plan = DeploymentAgent(ModuleLibraryProvider()).plan(scenario)

    assert plan.heat["type"] == "generator"
    assert set(plan.heat["hosts"]) == {"web1", "ca1"}
    assert plan.heat["hosts"]["web1"]["subnet"] == "enterprise"
    assert plan.heat["hosts"]["web1"]["image"] == "server_image"
    assert plan.heat["hosts"]["web1"]["floating_ip"] is True
    assert plan.heat["hosts"]["web1"]["roles"] == {"docker": []}
    assert "enterprise" in plan.heat["subnets"]


def test_per_kind_artifacts() -> None:
    scenario = _poc_scenario()
    plan = DeploymentAgent(ModuleLibraryProvider()).plan(scenario)
    by_vuln = {a.vuln_id: a for a in plan.module_artifacts}

    # vulhub -> a compose dropped on the host, sourced from the Vulhub directory.
    apache = by_vuln["v1"]
    assert apache.kind == "vulhub"
    assert apache.host == "web1"
    assert apache.vulhub_dir == "httpd/CVE-2021-41773"
    assert apache.role is None

    # castle_role -> the existing role/playbook assigned to the host.
    adcs = by_vuln["v2"]
    assert adcs.kind == "castle_role"
    assert adcs.host == "ca1"
    assert adcs.role == "vulnerable_adcs"
    assert adcs.vulhub_dir is None


def test_image_version_rejected_in_poc_mode() -> None:
    image_module = ModuleRecord(
        module_id="image_version:apache:2.4.49",
        service="http", port=80, cwe="CWE-22", cve="CVE-2021-41773",
        deploy_method={"kind": "image_version", "ref": "apache:2.4.49"},
        ground_truth_exploit="x", success_signal="y",
        grants="user_shell_on", requires="network_reachable",
    )
    library = _StubLibrary([image_module])

    scenario = _poc_scenario()
    scenario.vulnerabilities = scenario.vulnerabilities[:1]
    scenario.vulnerabilities[0].module_id = "image_version:apache:2.4.49"
    scenario.assets = scenario.assets[:1]
    scenario.topology.hosts = scenario.topology.hosts[:1]

    with pytest.raises(DeploymentError, match="image_version"):
        DeploymentAgent(library, poc_mode=True).plan(scenario)

    # Outside POC mode the same module is allowed.
    plan = DeploymentAgent(library, poc_mode=False).plan(scenario)
    assert plan.module_artifacts[0].kind == "image_version"


def test_domain_join_xor_containers_invariant() -> None:
    scenario = _poc_scenario()
    # Force the CA host (domain-joined) to also run the docker role -> a violation.
    scenario.topology.hosts[1].roles.append(RoleAssignment(name="docker"))

    with pytest.raises(DeploymentError, match="domain-joined and running containers"):
        DeploymentAgent(ModuleLibraryProvider()).plan(scenario)


def test_invariant_catches_vulhub_on_domain_host() -> None:
    """A vulhub module placed on a domain-joined host is a container/domain conflict too."""
    scenario = _poc_scenario()
    # Move the Apache (vulhub) vuln onto the domain-joined CA host.
    scenario.vulnerabilities[0].asset_id = "ca"
    # Drop the docker role from web1 so the only container signal is the module placement.
    scenario.topology.hosts[0].roles = []

    with pytest.raises(DeploymentError, match="domain-joined and running containers"):
        DeploymentAgent(ModuleLibraryProvider()).plan(scenario)


def test_manifest_and_files_written(tmp_path: Path = None) -> None:
    scenario = _poc_scenario()
    with tempfile.TemporaryDirectory() as raw:
        out_dir = Path(tmp_path) if tmp_path else Path(raw)
        written = deploy_scenario(scenario, ModuleLibraryProvider(), out_dir)

        # Heat, gradle.properties, the per-vulhub compose, and the manifest all land on disk.
        assert written["heat"].exists()
        assert written["heat"].name == "cyberfortress-enterprise.yaml"
        assert written["gradle_properties"].exists()
        assert written["manifest"].exists()
        assert "compose:v1" in written
        assert written["compose:v1"].exists()

        gradle = written["gradle_properties"].read_text()
        assert "templateName=cyberfortress-enterprise" in gradle
        assert "cloudConfigName=vandy-kw" in gradle

        manifest = json.loads(written["manifest"].read_text())
        assert manifest["stack_name"] == "poc1"
        assert manifest["cloud_config"] == "vandy-kw"
        # web1 requested a floating IP -> a host->IP placeholder for Stage 3, and it is the
        # foothold (no pivot of its own).
        assert manifest["hosts"]["web1"]["floating_ip"] is None
        assert "pivot" not in manifest["hosts"]["web1"]
        # ca1 has no floating IP -> it is reached through the foothold; the manifest records that
        # edge and a placeholder internal_ip the live deploy fills in.
        assert "floating_ip" not in manifest["hosts"]["ca1"]
        assert manifest["hosts"]["ca1"]["pivot"] == "web1"
        assert manifest["hosts"]["ca1"]["internal_ip"] is None
        kinds = {a["module_id"]: a["kind"] for a in manifest["module_artifacts"]}
        assert kinds["vulhub:apache:cve-2021-41773"] == "vulhub"
        assert kinds["castle_role:adcs:esc1"] == "castle_role"

        # The Heat file parses as YAML and round-trips the host set.
        heat_text = written["heat"].read_text()
        try:
            import yaml  # type: ignore

            loaded = yaml.safe_load(heat_text)
            assert set(loaded["hosts"]) == {"web1", "ca1"}
            assert loaded["type"] == "generator"
        except ImportError:
            # No PyYAML: at least confirm the emitter produced the expected keys.
            assert "type: generator" in heat_text
            assert "web1" in heat_text and "ca1" in heat_text


def run() -> None:
    test_heat_artifact_via_to_heat_dict()
    test_per_kind_artifacts()
    test_image_version_rejected_in_poc_mode()
    test_domain_join_xor_containers_invariant()
    test_invariant_catches_vulhub_on_domain_host()
    test_manifest_and_files_written()
    print("OK: deployment agent emits valid Heat, correct per-kind artifacts, bans "
          "image_version in POC mode, enforces the domain-join XOR containers invariant, "
          "and writes the deployment manifest.")


if __name__ == "__main__":
    run()
