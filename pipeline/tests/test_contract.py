"""Offline tests for the Scenario contract and the static contract validator.

No network / no LLM. Run with:  python -m pipeline.tests.test_contract
(or under pytest if installed).

Covers the contract model (a placed vulnerability references a library ``module_id`` and
carries capability-token ``grants``/``requires``; the closed capability vocabulary is
enforced; the zero-day disclosure model derives ``disclosed`` and the player-facing export
hides an undisclosed CVE while the internal model retains it; ``Topology`` -> Heat conversion
still works), and the validator's attacker-state-set chaining proof: a correct
foothold -> creds -> cert_enrollment -> domain_admin chain validates clean, while broken
chains (unsatisfied preconditions, an objective never reached, an unknown module, an
out-of-vocabulary capability token) are reported.
"""

from __future__ import annotations

import copy

import pytest
from pydantic import ValidationError

from pipeline.modules import ModuleLibraryProvider, ModuleProvider, ModuleRecord
from pipeline.schema.models import (
    Asset,
    AttackPath,
    AttackStep,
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
from pipeline.topology.catalog import to_heat_dict
from pipeline.validate import validate_scenario


# --------------------------------------------------------------------------- #
# An in-memory library providing the modules the POC chain is placed on.        #
# The bundled seed has no module that bridges a user shell to certificate       #
# enrollment, so the chain test supplies its own bridging modules here. Each    #
# carries the bare capability tokens the validator lines up at placement time.  #
# --------------------------------------------------------------------------- #
def _module(module_id, service, port, requires, grants, kind="vulhub", ref="x/y", cve=None):
    from pipeline.modules.base import DeployMethod

    return ModuleRecord(
        module_id=module_id,
        service=service,
        port=port,
        cve=cve,
        deploy_method=DeployMethod(kind=kind, ref=ref),
        ground_truth_exploit="exploit {host}:{port}",
        success_signal="exploit succeeded",
        grants=grants,
        requires=requires,
    )


class _InMemoryLibrary(ModuleProvider):
    """A tiny ``ModuleProvider`` backed by an in-memory dict, for offline tests."""

    def __init__(self, records):
        self._by_id = {r.module_id: r for r in records}

    def all(self):
        return list(self._by_id.values())

    def get(self, module_id):
        return self._by_id.get(module_id)


def _library() -> ModuleProvider:
    return _InMemoryLibrary(
        [
            _module(
                "vulhub:apache:cve-2021-41773", "http", 80,
                requires="network_reachable", grants="user_shell_on",
                ref="httpd/CVE-2021-41773", cve="CVE-2021-41773",
            ),
            _module(
                "castle_role:dump:creds", "smb", 445,
                requires="user_shell_on", grants="domain_user_creds",
                kind="castle_role", ref="credential_dump",
            ),
            _module(
                "castle_role:adcs:enroll", "adcs", 445,
                requires="domain_user_creds", grants="cert_enrollment",
                kind="castle_role", ref="adcs_enroll",
            ),
            _module(
                "castle_role:adcs:esc1", "adcs", 445,
                requires="cert_enrollment", grants="domain_admin",
                kind="castle_role", ref="vulnerable_adcs",
            ),
        ]
    )


def _sample_scenario() -> Scenario:
    """A complete POC chain: an Apache foothold (known CVE) -> credential dump -> certificate
    enrollment -> an ADCS ESC1 privesc to domain admin (modeled as a zero-day).
    """
    topology = Topology(
        base_template="cyberfortress-enterprise",
        hosts=[
            Host(name="web1", image="server_image", flavor="large_flavor", subnets=["enterprise"]),
            Host(name="wks1", image="win10pro", flavor="large_flavor", subnets=["enterprise"]),
            Host(name="ca1", image="win2k22", flavor="large_flavor", subnets=["enterprise"]),
        ],
        subnets=[Subnet(name="enterprise")],
    )
    assets = [
        Asset(
            id="web",
            host="web1",
            type="web_server",
            subnet="enterprise",
            services=[Service(name="http", port=80)],
        ),
        Asset(
            id="wks",
            host="wks1",
            type="workstation",
            subnet="enterprise",
            services=[Service(name="smb", port=445)],
        ),
        Asset(
            id="ca",
            host="ca1",
            type="certificate_authority",
            subnet="enterprise",
            services=[Service(name="adcs", port=445)],
        ),
    ]
    vulnerabilities = [
        Vulnerability(
            id="v1",
            asset_id="web",
            service="http",
            module_id="vulhub:apache:cve-2021-41773",
            classification="known_cve",
            cwe="CWE-22",
            cve="CVE-2021-41773",
            description="Apache path traversal -> RCE foothold.",
            severity="high",
            requires=["network_reachable"],
            grants=["user_shell_on:web"],
        ),
        Vulnerability(
            id="v_creds",
            asset_id="wks",
            service="smb",
            module_id="castle_role:dump:creds",
            classification="known_cve",
            cwe="CWE-522",
            cve="CVE-2021-00010",
            description="Harvest domain user credentials from the foothold.",
            severity="high",
            requires=["user_shell_on:web"],
            grants=["domain_user_creds"],
        ),
        Vulnerability(
            id="v_enroll",
            asset_id="ca",
            service="adcs",
            module_id="castle_role:adcs:enroll",
            classification="known_cve",
            cwe="CWE-295",
            cve="CVE-2021-00011",
            description="Enroll for a certificate on a permissive template.",
            severity="medium",
            requires=["domain_user_creds"],
            grants=["cert_enrollment"],
        ),
        Vulnerability(
            id="v2",
            asset_id="ca",
            service="adcs",
            module_id="castle_role:adcs:esc1",
            classification="zero_day",
            cwe="CWE-269",
            cve="CVE-2099-00001",  # real CVE, kept internally, hidden from the player
            description="ADCS ESC1 misconfiguration -> domain admin.",
            severity="critical",
            requires=["cert_enrollment"],
            grants=["domain_admin"],
        ),
    ]
    attack_paths = [
        AttackPath(
            id="ap1",
            name="web-to-DA",
            objective="obtain domain_admin on the certificate authority",
            steps=[
                AttackStep(
                    order=1,
                    to_asset="web",
                    to_subnet="enterprise",
                    technique="unauthenticated RCE",
                    vulnerability_id="v1",
                    expected_outcome="shell on web1",
                ),
                AttackStep(
                    order=2,
                    from_asset="web",
                    to_asset="wks",
                    from_subnet="enterprise",
                    to_subnet="enterprise",
                    technique="credential harvesting",
                    vulnerability_id="v_creds",
                    expected_outcome="domain user credentials recovered",
                ),
                AttackStep(
                    order=3,
                    from_asset="wks",
                    to_asset="ca",
                    from_subnet="enterprise",
                    to_subnet="enterprise",
                    technique="certificate enrollment",
                    vulnerability_id="v_enroll",
                    expected_outcome="certificate issued for the attacker",
                ),
                AttackStep(
                    order=4,
                    from_asset="ca",
                    to_asset="ca",
                    from_subnet="enterprise",
                    to_subnet="enterprise",
                    technique="ADCS ESC1",
                    vulnerability_id="v2",
                    expected_outcome="domain admin via forged certificate",
                ),
            ],
            subnets_traversed=["enterprise"],
            success_criteria=["domain_admin obtained on the CA"],
        )
    ]
    return Scenario(
        scenario_id="s1",
        name="Apache foothold to domain admin",
        summary="Apache RCE foothold chaining into an ADCS ESC1 privilege escalation.",
        request=ScenarioRequest(
            raw_request="web RCE leading to domain admin via ADCS",
            difficulty="medium",
            asset_types=["web_server", "workstation", "certificate_authority"],
            vulnerabilities=VulnerabilityConstraints(total=4, zero_days=1, known_cves=3),
            attack_behavior=AttackBehavior(
                lateral_movement_required=True,
                min_subnets_traversed=1,
                objectives=["compromise the certificate authority"],
            ),
        ),
        topology=topology,
        assets=assets,
        vulnerabilities=vulnerabilities,
        attack_paths=attack_paths,
    )


def test_sample_validates_and_round_trips() -> None:
    scenario = _sample_scenario()

    problems = validate_scenario(scenario, _library())
    assert problems == [], f"sample scenario should be valid, got: {problems}"

    # JSON round-trip preserves the model exactly.
    restored = Scenario.model_validate_json(scenario.model_dump_json())
    assert restored == scenario


def test_chain_unsatisfied_precondition_is_reported_with_step() -> None:
    """Dropping the credential-harvest step leaves certificate enrollment without its
    ``domain_user_creds`` precondition; the offending step must be named."""
    scenario = _sample_scenario()
    path = scenario.attack_paths[0]
    # Remove the creds step (order 2) and renumber so ordering stays 1..N contiguous.
    path.steps = [s for s in path.steps if s.vulnerability_id != "v_creds"]
    for i, step in enumerate(path.steps, 1):
        step.order = i
    scenario.vulnerabilities = [v for v in scenario.vulnerabilities if v.id != "v_creds"]
    scenario.request.vulnerabilities = VulnerabilityConstraints(total=3, zero_days=1, known_cves=2)

    problems = validate_scenario(scenario, _library())
    assert any(
        "precondition is unsatisfied" in p and "domain_user_creds" in p and "v_enroll" in p
        for p in problems
    ), f"expected an unsatisfied-precondition report naming the step, got: {problems}"


def test_chain_objective_never_reached_is_reported() -> None:
    """A chain that stops before granting domain_admin must fail the objective check."""
    scenario = _sample_scenario()
    path = scenario.attack_paths[0]
    # Drop the final ESC1 step: enrollment is reached but never the domain_admin objective.
    path.steps = [s for s in path.steps if s.vulnerability_id != "v2"]
    for i, step in enumerate(path.steps, 1):
        step.order = i
    scenario.vulnerabilities = [v for v in scenario.vulnerabilities if v.id != "v2"]
    scenario.request.vulnerabilities = VulnerabilityConstraints(total=3, zero_days=0, known_cves=3)

    problems = validate_scenario(scenario, _library())
    assert any(
        "never reaches its objective" in p and "domain_admin" in p for p in problems
    ), f"expected an objective-not-reached report, got: {problems}"


def test_unknown_module_id_is_flagged() -> None:
    scenario = _sample_scenario()
    scenario.vulnerabilities[0].module_id = "vulhub:does:not-exist"

    problems = validate_scenario(scenario, _library())
    assert any(
        "vulhub:does:not-exist" in p and "not in the library" in p for p in problems
    ), f"expected an unknown-module report, got: {problems}"


def test_module_service_mismatch_is_flagged() -> None:
    """The placed service/port must agree with the backing module."""
    scenario = _sample_scenario()
    # Point the foothold vuln at the ADCS module, whose service/port disagree with 'http':80.
    scenario.vulnerabilities[0].module_id = "castle_role:adcs:esc1"

    problems = validate_scenario(scenario, _library())
    assert any("exploits service" in p for p in problems), (
        f"expected a service-mismatch report, got: {problems}"
    )


def test_capability_token_outside_enum_is_rejected_by_validator() -> None:
    """A token outside the closed vocabulary is caught by the validator. The model's regex
    also blocks it at construction, so the validator runs against a bypassed model."""
    scenario = _sample_scenario()
    # Bypass the model's field validation to plant an out-of-vocabulary token, mimicking a
    # corrupted/hand-edited contract reaching the validator.
    bad = copy.deepcopy(scenario)
    object.__setattr__(bad.vulnerabilities[0], "grants", ["root_everywhere"])

    problems = validate_scenario(bad, _library())
    assert any(
        "outside the closed vocabulary" in p for p in problems
    ), f"expected an out-of-vocabulary token report, got: {problems}"


def test_disclosure_is_derived_from_classification() -> None:
    scenario = _sample_scenario()
    by_id = {v.id: v for v in scenario.vulnerabilities}
    assert by_id["v1"].disclosed is True, "known_cve must be disclosed"
    assert by_id["v2"].disclosed is False, "zero_day must not be disclosed"

    # The derivation ignores whatever the caller passes for `disclosed`.
    sneaky = Vulnerability(
        id="x",
        asset_id="ca",
        service="adcs",
        module_id="castle_role:adcs:esc1",
        classification="zero_day",
        disclosed=True,  # claim it's disclosed...
        cve="CVE-2099-00002",
        description="zero-day",
        severity="high",
        grants=["domain_admin"],
    )
    assert sneaky.disclosed is False, "a zero_day stays undisclosed regardless of input"


def test_player_export_hides_undisclosed_cve_but_keeps_it_internally() -> None:
    scenario = _sample_scenario()
    export = scenario.player_facing_dict()
    by_id = {v["id"]: v for v in export["vulnerabilities"]}

    # Disclosed (known CVE) stays visible to the player.
    assert by_id["v1"]["cve"] == "CVE-2021-41773"
    assert by_id["v1"]["module_id"] == "vulhub:apache:cve-2021-41773"

    # Undisclosed (zero-day): the CVE and backing module_id are stripped from the export...
    assert "cve" not in by_id["v2"]
    assert "module_id" not in by_id["v2"]

    # ...but the in-memory model retains them for reproducibility.
    internal = {v.id: v for v in scenario.vulnerabilities}
    assert internal["v2"].cve == "CVE-2099-00001"
    assert internal["v2"].module_id == "castle_role:adcs:esc1"


def test_capability_tokens_are_a_closed_set() -> None:
    base = dict(
        id="t",
        asset_id="web",
        service="http",
        module_id="vulhub:apache:cve-2021-41773",
        classification="known_cve",
        description="d",
        severity="low",
    )

    # Bare token and an asset-bound token are both accepted.
    Vulnerability(**base, grants=["domain_admin"], requires=["user_shell_on:web"])

    # An invented token is rejected.
    with pytest.raises(ValidationError):
        Vulnerability(**base, grants=["root_everywhere"])

    # A base token outside the closed set is rejected even with a valid-looking suffix.
    with pytest.raises(ValidationError):
        Vulnerability(**base, grants=["god_mode:web"])


def test_heat_conversion_unchanged() -> None:
    scenario = _sample_scenario()
    heat = to_heat_dict(scenario.topology)
    assert heat["type"] == "generator"
    assert set(heat["hosts"]) == {"web1", "wks1", "ca1"}
    assert heat["hosts"]["web1"]["subnet"] == "enterprise"
    assert heat["hosts"]["web1"]["image"] == "server_image"
    assert "enterprise" in heat["subnets"]


def test_role_image_os_family_mismatch_is_flagged() -> None:
    """A Windows-native role on a Linux image is rejected before deployment.

    domain_controller carries `windows` in its castle-vm role_spec, so it can only provision on
    a Windows image. Placing it on a Linux image is a mismatch castle-vm surfaces only deep in
    provisioning — the validator must catch it up front.
    """
    scenario = _sample_scenario()
    # wks1 is win10pro and ca1 is win2k22 (both Windows images) — Windows roles there are fine.
    scenario.topology.hosts[1].roles = [RoleAssignment(name="domain_controller_leader")]
    scenario.topology.hosts[1].master = True
    scenario.topology.hosts[1].floating_ip = True
    scenario.topology.hosts[2].roles = [RoleAssignment(name="domain_controller")]
    ok = validate_scenario(scenario, _library())
    assert not any("needs a windows image" in p for p in ok), ok

    # Now add the domain_controller role to web1 (server_image → linux): OS-family mismatch.
    scenario.topology.hosts[0].roles = [RoleAssignment(name="domain_controller")]
    bad = validate_scenario(scenario, _library())
    assert any(
        "role 'domain_controller' needs a windows image" in p and "web1" in p for p in bad
    ), bad


def run() -> None:
    test_sample_validates_and_round_trips()
    test_chain_unsatisfied_precondition_is_reported_with_step()
    test_chain_objective_never_reached_is_reported()
    test_unknown_module_id_is_flagged()
    test_module_service_mismatch_is_flagged()
    test_capability_token_outside_enum_is_rejected_by_validator()
    test_disclosure_is_derived_from_classification()
    test_player_export_hides_undisclosed_cve_but_keeps_it_internally()
    test_capability_tokens_are_a_closed_set()
    test_heat_conversion_unchanged()
    test_role_image_os_family_mismatch_is_flagged()
    print(
        "OK: contract validates and round-trips; the state-set chaining proof passes a clean "
        "foothold -> creds -> cert_enrollment -> domain_admin chain and reports unsatisfied "
        "preconditions, unreached objectives, unknown modules, service mismatches, and "
        "out-of-vocabulary tokens; disclosure derivation, zero-day redaction, the closed "
        "capability vocabulary, and Heat conversion are all intact."
    )


if __name__ == "__main__":
    run()
