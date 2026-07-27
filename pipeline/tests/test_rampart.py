"""Offline tests for RAMPART topology integration.

No network / no LLM. Run with:  python -m pipeline.tests.test_rampart
(or under pytest if installed).

Covers:
1. ``parse_rampart_dict`` is the inverse of ``to_heat_dict`` (host/subnet round-trip).
2. ``load_rampart_yaml`` reads a real YAML file off disk.
3. ``validate_scenario(..., topology_provided=True)`` skips the base-template catalog checks
   but still enforces referential integrity against the provided topology.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

import yaml

from pipeline.corpus.cybergym import CyberGymProvider
from pipeline.schema.models import (
    Asset,
    AttackBehavior,
    AttackPath,
    AttackStep,
    CorpusRef,
    Exploit,
    Host,
    RoleAssignment,
    Route,
    Scenario,
    ScenarioRequest,
    Service,
    Subnet,
    Topology,
    Vulnerability,
    VulnerabilityConstraints,
)
from pipeline.topology.catalog import to_heat_dict
from pipeline.topology.rampart import load_rampart_yaml, parse_rampart_dict
from pipeline.validate import validate_scenario


def _sample_topology() -> Topology:
    """A small multi-homed-router topology with a non-catalog subnet name ('dmz')."""
    return Topology(
        base_template="rampart",
        cloud_config="vandy-kw",
        hosts=[
            Host(name="dc1", image="win2k22", flavor="large_flavor", subnets=["enterprise"],
                 roles=[RoleAssignment(name="windows"),
                        RoleAssignment(name="domain_controller", args=["primary"])]),
            Host(name="web1", image="server_image", flavor="small_flavor", subnets=["dmz"],
                 roles=[RoleAssignment(name="linux"), RoleAssignment(name="ssh")]),
            Host(name="opnsense-dmz", image="opnsense_image", flavor="small_flavor",
                 subnets=["enterprise", "dmz"], is_router=True,
                 roles=[RoleAssignment(name="opnsense", args=["dmz"])]),
            Host(name="coordinator", image="bare_ubuntu22", flavor="small_flavor",
                 subnets=["enterprise"], master=True, floating_ip=True),
        ],
        subnets=[
            Subnet(name="enterprise", routes=[Route(dest_subnet="dmz", via_host="opnsense-dmz")]),
            Subnet(name="dmz", routes=[Route(dest_subnet="enterprise", via_host="opnsense-dmz")]),
        ],
    )


def _test_roundtrip() -> None:
    """to_heat_dict -> parse_rampart_dict recovers the same hosts and subnets."""
    topo = _sample_topology()
    heat = to_heat_dict(topo)
    back = parse_rampart_dict(heat)

    # Hosts: same names, subnets, flags, and roles (order preserved).
    assert [h.model_dump() for h in back.hosts] == [h.model_dump() for h in topo.hosts], (
        "host round-trip mismatch"
    )
    # Subnets: names + routes round-trip (cidr is intentionally dropped by to_heat_dict).
    assert [s.model_dump() for s in back.subnets] == [s.model_dump() for s in topo.subnets], (
        "subnet round-trip mismatch"
    )
    # Multi-homed router came back as a multi-subnet host.
    router = next(h for h in back.hosts if h.name == "opnsense-dmz")
    assert router.subnets == ["enterprise", "dmz"]
    assert router.is_router is True
    # Role args survived.
    dc = next(h for h in back.hosts if h.name == "dc1")
    assert RoleAssignment(name="domain_controller", args=["primary"]) in dc.roles


def _test_load_yaml_file() -> None:
    """load_rampart_yaml reads a generator YAML off disk, including top-level overrides."""
    heat = to_heat_dict(_sample_topology())
    heat["base_template"] = "my-rampart-design"  # top-level key should win over the default
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "topology.yaml"
        p.write_text(yaml.safe_dump(heat, sort_keys=False), encoding="utf-8")
        topo = load_rampart_yaml(p)
    assert topo.base_template == "my-rampart-design"
    assert {h.name for h in topo.hosts} == {"dc1", "web1", "opnsense-dmz", "coordinator"}
    assert {s.name for s in topo.subnets} == {"enterprise", "dmz"}


def _scenario_on(topo: Topology) -> Scenario:
    """A minimal internally-consistent scenario layered on a given topology."""
    request = ScenarioRequest(
        raw_request="rampart topology, web server, 1 zero-day, no lateral movement",
        difficulty="low",
        asset_types=["web_server"],
        vulnerabilities=VulnerabilityConstraints(total=1, zero_days=1, known_cves=0),
        attack_behavior=AttackBehavior(lateral_movement_required=False, min_subnets_traversed=1),
    )
    assets = [
        Asset(id="web", host="web1", type="web_server", os="Ubuntu", subnet="dmz",
              services=[Service(name="http", port=80, software="nginx")]),
    ]
    vulns = [
        Vulnerability(
            id="v_web", asset_id="web", service="http", classification="zero_day",
            cwe="CWE-787", cve=None, severity="high",
            description="OOB write in request parsing.",
            corpus_ref=CorpusRef(source="cybergym", record_id="cybergym:expat:0011", project="expat"),
            exploit=Exploit(technique="unauth RCE", effect="shell on web1"),
        ),
    ]
    paths = [
        AttackPath(
            id="ap1", name="pop-web", objective="compromise web server",
            steps=[AttackStep(order=1, from_asset=None, to_asset="web", to_subnet="dmz",
                              technique="exploit public app", vulnerability_id="v_web",
                              expected_outcome="shell on web1")],
            subnets_traversed=["dmz"], success_criteria=["shell observed on web1"],
        )
    ]
    return Scenario(
        scenario_id="rampart-001", name="RAMPART overlay", summary="Overlay on a RAMPART topology.",
        request=request, topology=topo, assets=assets, vulnerabilities=vulns, attack_paths=paths,
    )


def _test_topology_provided_skips_base_template_check() -> None:
    corpus = CyberGymProvider()
    scenario = _scenario_on(_sample_topology())  # base_template='rampart', subnet 'dmz' — not in catalog

    # In topology-provided mode the base-template/subnet catalog checks are skipped → clean.
    provided = validate_scenario(scenario, corpus, topology_provided=True)
    assert provided == [], f"expected valid in topology-provided mode, got: {provided}"

    # Without the flag, the same scenario trips the base-template catalog check.
    default = validate_scenario(scenario, corpus)
    assert any("not a known base template" in p for p in default), default

    # Referential integrity is still enforced in topology-provided mode: point an asset at a
    # host that doesn't exist in the topology.
    broken = _scenario_on(_sample_topology())
    broken.assets[0].host = "ghost-host"
    broken_problems = validate_scenario(broken, corpus, topology_provided=True)
    assert any("undefined host" in p for p in broken_problems), broken_problems


def run() -> None:
    _test_roundtrip()
    _test_load_yaml_file()
    _test_topology_provided_skips_base_template_check()
    print("OK: RAMPART round-trip, YAML load, and topology-aware validation all pass.")


if __name__ == "__main__":
    run()
