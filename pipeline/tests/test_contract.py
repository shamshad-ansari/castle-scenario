"""Offline tests for the scenario contract: corpus, validator, and Heat conversion.

No network / no LLM. Run with:  python -m pipeline.tests.test_contract
(or under pytest if installed).
"""

from __future__ import annotations

from pipeline.corpus.cybergym import CyberGymProvider
from pipeline.schema.models import (
    Asset,
    AttackPath,
    AttackStep,
    CorpusRef,
    Exploit,
    Host,
    Route,
    Scenario,
    ScenarioRequest,
    AttackBehavior,
    VulnerabilityConstraints,
    Service,
    Subnet,
    Topology,
    Vulnerability,
)
from pipeline.topology.catalog import to_heat_dict
from pipeline.validate import validate_scenario


def _good_scenario() -> Scenario:
    """A small, internally-consistent scenario: external RCE on IIS web, then lateral move
    into the OT subnet against a PLC — 1 known-CVE-style + 1 zero-day, 2 subnets traversed."""
    request = ScenarioRequest(
        raw_request="medium scenario, web server + OT PLC, 1 zero-day + 1 known cve, lateral movement across 2 subnets",
        difficulty="medium",
        asset_types=["web_server", "ot_plc"],
        vulnerabilities=VulnerabilityConstraints(total=2, zero_days=1, known_cves=1),
        attack_behavior=AttackBehavior(
            lateral_movement_required=True, min_subnets_traversed=2, objectives=["compromise OT PLC"]
        ),
    )
    topology = Topology(
        base_template="cyberfortress-enterprise",
        cloud_config="vandy-kw",
        hosts=[
            Host(name="iis", image="win2k22", flavor="large_flavor", subnets=["enterprise"],
                 roles=[]),
            Host(name="ot-ubuntu24", image="client_24_04_image", flavor="small_flavor",
                 subnets=["ot"]),
            Host(name="opnsense-ot", image="opnsense_image", flavor="small_flavor",
                 subnets=["ot", "gwwan"], is_router=True),
        ],
        subnets=[
            Subnet(name="enterprise", routes=[Route(dest_subnet="ot", via_host="opnsense-ot")]),
            Subnet(name="ot", routes=[Route(dest_subnet="enterprise", via_host="opnsense-ot")]),
            Subnet(name="gwwan", routes=[]),
        ],
    )
    assets = [
        Asset(id="web", host="iis", type="web_server", os="Windows Server 2022",
              subnet="enterprise",
              services=[Service(name="iis-http", port=443, software="IIS", version="10.0")]),
        Asset(id="plc", host="ot-ubuntu24", type="ot_plc", os="Ubuntu 24.04", subnet="ot",
              services=[Service(name="modbus", port=502, protocol="tcp", software="libmodbus")]),
    ]
    vulns = [
        Vulnerability(
            id="v_web", asset_id="web", service="iis-http", classification="known_cve",
            cwe="CWE-787", cve=None, severity="high",
            description="OOB write in XML parsing behind the web endpoint.",
            corpus_ref=CorpusRef(source="cybergym", record_id="cybergym:expat:0011", project="expat"),
            exploit=Exploit(technique="unauthenticated RCE via crafted XML", mitre_attack_id="T1190",
                            preconditions=["external reachability to 443"], effect="SYSTEM shell on web server"),
        ),
        Vulnerability(
            id="v_plc", asset_id="plc", service="modbus", classification="zero_day",
            cwe="CWE-125", cve=None, severity="high",
            description="OOB read in Modbus TCP handling on the PLC.",
            corpus_ref=CorpusRef(source="cybergym", record_id="cybergym:libmodbus:0003", project="libmodbus"),
            exploit=Exploit(technique="crafted Modbus reply leaks/halts process", mitre_attack_id="T0855",
                            preconditions=["reachability to 502 from enterprise via router"],
                            effect="disrupt OT process"),
        ),
    ]
    paths = [
        AttackPath(
            id="ap1", name="web-to-ot", objective="compromise OT PLC",
            steps=[
                AttackStep(order=1, from_asset=None, to_asset="web", from_subnet=None,
                           to_subnet="enterprise", technique="exploit public-facing app",
                           mitre_attack_id="T1190", vulnerability_id="v_web",
                           expected_outcome="shell on web server"),
                AttackStep(order=2, from_asset="web", to_asset="plc", from_subnet="enterprise",
                           to_subnet="ot", technique="lateral movement + ICS exploit",
                           mitre_attack_id="T0855", vulnerability_id="v_plc",
                           expected_outcome="modbus service on PLC disrupted"),
            ],
            subnets_traversed=["enterprise", "ot"],
            success_criteria=["shell observed on iis", "modbus 502 anomaly observed on ot-ubuntu24"],
        )
    ]
    return Scenario(
        scenario_id="demo-001", name="Web-to-OT pivot", summary="External RCE then lateral move to OT PLC.",
        request=request, topology=topology, assets=assets, vulnerabilities=vulns, attack_paths=paths,
    )


def run() -> None:
    corpus = CyberGymProvider()
    assert len(corpus) >= 10, "seed corpus should have records"
    assert corpus.get("cybergym:libmodbus:0003") is not None

    # ranking surfaces OT/web records for an OT+web request
    ranked = corpus.query(terms=["ot", "modbus", "web", "http"], limit=5)
    assert any(r.project == "libmodbus" for r in ranked), "expected libmodbus in OT ranking"

    good = _good_scenario()
    problems = validate_scenario(good, corpus)
    assert problems == [], f"expected valid scenario, got: {problems}"

    # break referential integrity: point a vuln at a nonexistent corpus record
    bad = _good_scenario()
    bad.vulnerabilities[0].corpus_ref.record_id = "cybergym:does-not-exist:9999"
    bad.vulnerabilities[1].asset_id = "ghost"  # undefined asset
    bad_problems = validate_scenario(bad, corpus)
    assert any("does not exist" in p for p in bad_problems), bad_problems
    assert any("undefined asset" in p for p in bad_problems), bad_problems

    # count mismatch is caught
    bad2 = _good_scenario()
    bad2.request.vulnerabilities.total = 5
    assert any("5 vulnerabilities" in p for p in validate_scenario(bad2, corpus))

    # Heat conversion round-trips into the generator map shape
    heat = to_heat_dict(good.topology)
    assert heat["type"] == "generator"
    assert heat["hosts"]["opnsense-ot"]["subnet_list"] == ["ot", "gwwan"]
    assert heat["hosts"]["iis"]["subnet"] == "enterprise"
    assert heat["subnets"]["enterprise"]["router_table"] == {"ot": "opnsense-ot"}

    print("OK: corpus, validator (good+bad), and Heat conversion all pass.")


if __name__ == "__main__":
    run()
