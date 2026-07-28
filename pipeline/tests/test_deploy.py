"""Offline tests for the Deployment Agent + the native (Ansible-runner) deploy backend.

No network / no Ansible / no OpenStack. Run with:  python -m pipeline.tests.test_deploy
(or under pytest if installed).

Covers the S1 acceptance criteria for the deploy spine: a scenario translates to a manifest and
writes its artifacts offline; deploy dispatch goes through the per-kind ``DEPLOY_BUILDERS``
registry; and the native builder invokes ``ansible-playbook`` against a topology-derived inventory
limited to the placed host/role — all verifiable against a mock command runner.
"""

from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path
from typing import List

from pipeline.deploy import DeploymentAgent, DeploymentError, ModuleArtifact
from pipeline.deploy.native import (
    DEPLOY_BUILDERS,
    RoleDeployRequest,
    deploy_native_modules,
    generate_inventory,
    run_role_builder,
)
from pipeline.modules import DeployMethod, InMemoryModuleProvider, ModuleRecord
from pipeline.schema.models import (
    Asset,
    AttackBehavior,
    Exploit,
    Host,
    Scenario,
    ScenarioRequest,
    Service,
    Subnet,
    Topology,
    Vulnerability,
    VulnerabilityConstraints,
    CorpusRef,
)


# --------------------------------------------------------------------------- #
# Fixtures                                                                     #
# --------------------------------------------------------------------------- #
def _library() -> InMemoryModuleProvider:
    """A tiny library: an Apache native_service foothold + a sudo native_config privesc."""
    apache = ModuleRecord(
        module_id="native:apache:cve-2021-41773",
        service="http",
        port=8080,
        cwe="CWE-22",
        cve="CVE-2021-41773",
        deploy_method=DeployMethod(kind="native_service", ref="apache_cve_2021_41773"),
        ground_truth_exploit="curl --path-as-is {host}:{port}/cgi-bin/.%2e/...",
        success_signal="uid=",
        grants="shell",
        requires="network",
        keywords=["apache", "httpd", "rce"],
        runnable=False,
    )
    sudo = ModuleRecord(
        module_id="native:sudo:nopasswd",
        service="local",
        port=None,
        cwe="CWE-250",
        cve=None,
        deploy_method=DeployMethod(kind="native_config", ref="sudo_nopasswd_privesc"),
        ground_truth_exploit="sudo -n /bin/bash -c id",
        success_signal="uid=0(root)",
        grants="root",
        requires="shell",
        keywords=["sudo", "privesc"],
        runnable=False,
    )
    return InMemoryModuleProvider([apache, sudo])


def _scenario() -> Scenario:
    """A 2-host chain: web1 (floating foothold) + app1 (internal, pivoted through web1)."""
    topology = Topology(
        base_template="cyberfortress-enterprise",
        cloud_config="vandy-kw",
        hosts=[
            Host(
                name="web1",
                image="bare_ubuntu22",
                flavor="small_flavor",
                subnets=["dmz"],
                floating_ip=True,
                master=True,
            ),
            Host(
                name="app1",
                image="bare_ubuntu22",
                flavor="small_flavor",
                subnets=["internal"],
            ),
        ],
        subnets=[Subnet(name="dmz"), Subnet(name="internal")],
    )
    assets = [
        Asset(
            id="web",
            host="web1",
            type="web_server",
            subnet="dmz",
            services=[Service(name="http", port=8080, software="Apache httpd", version="2.4.49")],
        ),
        Asset(id="app", host="app1", type="other", subnet="internal"),
    ]
    exploit = Exploit(technique="unauthenticated RCE", effect="shell on the web server")
    vulns = [
        Vulnerability(
            id="v-apache",
            asset_id="web",
            service="http",
            module_id="native:apache:cve-2021-41773",
            classification="known_cve",
            cve="CVE-2021-41773",
            description="Apache 2.4.49 path traversal / RCE.",
            severity="critical",
            corpus_ref=CorpusRef(source="synthetic"),
            exploit=exploit,
        ),
        Vulnerability(
            id="v-sudo",
            asset_id="app",
            service="local",
            module_id="native:sudo:nopasswd",
            classification="known_cve",
            description="NOPASSWD sudo misconfig -> root.",
            severity="high",
            corpus_ref=CorpusRef(source="synthetic"),
            exploit=Exploit(technique="sudo misconfig", effect="root on app server"),
        ),
    ]
    return Scenario(
        scenario_id="s1-native-demo",
        name="Native chain demo",
        summary="Apache RCE foothold pivoting to a sudo privesc.",
        request=ScenarioRequest(
            raw_request="native chain",
            difficulty="medium",
            asset_types=["web_server"],
            vulnerabilities=VulnerabilityConstraints(total=2, known_cves=2),
            attack_behavior=AttackBehavior(lateral_movement_required=True, min_subnets_traversed=2),
        ),
        topology=topology,
        assets=assets,
        vulnerabilities=vulns,
        attack_paths=[],
    )


class _RecordingRunner:
    """A mock ``CommandRunner`` that records invocations and returns a canned PLAY RECAP."""

    def __init__(self, *, returncode: int = 0, recap: str = "") -> None:
        self.returncode = returncode
        self.recap = recap
        self.calls: List[dict] = []

    def __call__(self, command, cwd=None, **_) -> subprocess.CompletedProcess:
        self.calls.append({"command": list(command), "cwd": cwd})
        return subprocess.CompletedProcess(command, self.returncode, stdout=self.recap, stderr="")


_CLEAN_RECAP = (
    "PLAY RECAP ***\n"
    "web1 : ok=6    changed=4    unreachable=0    failed=0    skipped=1\n"
    "app1 : ok=3    changed=2    unreachable=0    failed=0    skipped=0\n"
)


# --------------------------------------------------------------------------- #
# Tests                                                                        #
# --------------------------------------------------------------------------- #
def test_plan_and_manifest() -> None:
    """A scenario translates to a plan whose manifest carries the placed native artifacts."""
    plan = DeploymentAgent(_library()).plan(_scenario())

    arts = {a.vuln_id: a for a in plan.module_artifacts}
    assert arts["v-apache"].kind == "native_service"
    assert arts["v-apache"].role == "apache_cve_2021_41773"
    assert arts["v-apache"].port == 8080
    assert arts["v-sudo"].kind == "native_config"
    assert arts["v-sudo"].role == "sudo_nopasswd_privesc"
    assert arts["v-sudo"].port is None

    manifest = plan.manifest()
    # web1 is the floating foothold; app1 is pivoted through it.
    assert "floating_ip" in manifest["hosts"]["web1"]
    assert manifest["hosts"]["app1"]["pivot"] == "web1"
    ids = {a["vuln_id"]: a for a in manifest["module_artifacts"]}
    assert ids["v-apache"]["role"] == "apache_cve_2021_41773" and ids["v-apache"]["port"] == 8080
    print("OK: scenario -> plan -> manifest with native artifacts and pivot routing.")


def test_write_artifacts_offline() -> None:
    """The plan writes heat, gradle.properties, and the manifest — no network."""
    with tempfile.TemporaryDirectory() as tmp:
        written = DeploymentAgent(_library()).deploy(_scenario(), out_dir=tmp)
        for key in ("heat", "gradle_properties", "manifest"):
            assert written[key].exists(), f"missing artifact {key}"
        gradle = written["gradle_properties"].read_text()
        assert "templateName=cyberfortress-enterprise" in gradle
        assert "cloudConfigName=vandy-kw" in gradle
    print("OK: deploy writes heat + gradle + manifest artifacts offline.")


def test_registry_shape() -> None:
    """Dispatch goes through the per-kind registry; only the two native kinds have a builder."""
    assert DEPLOY_BUILDERS["native_service"] is run_role_builder
    assert DEPLOY_BUILDERS["native_config"] is run_role_builder
    assert "vulhub" not in DEPLOY_BUILDERS and "castle_role" not in DEPLOY_BUILDERS
    print("OK: DEPLOY_BUILDERS registry maps both native kinds to the Ansible runner.")


def test_native_dispatch_against_mock_runner() -> None:
    """The native builder invokes ansible-playbook, limited to the placed host/role, offline."""
    plan = DeploymentAgent(_library()).plan(_scenario())
    # Simulate the post-deploy address resolution the live deploy performs.
    plan.floating_ips["web1"] = "10.101.1.5"
    plan.internal_ips["web1"] = "10.0.0.5"
    plan.internal_ips["app1"] = "10.0.1.7"

    runner = _RecordingRunner(recap=_CLEAN_RECAP)
    with tempfile.TemporaryDirectory() as tmp:
        outcomes = deploy_native_modules(
            plan.module_artifacts, plan.manifest()["hosts"], runner=runner, workdir=Path(tmp)
        )

        assert len(outcomes) == 2 and all(o.ok for o in outcomes)

        # Every dispatch is an ansible-playbook run, -i <inventory>, --limit <that host>.
        by_host = {o.host: o for o in outcomes}
        for host, role in [("web1", "apache_cve_2021_41773"), ("app1", "sudo_nopasswd_privesc")]:
            cmd = by_host[host].command
            assert cmd[0] == "ansible-playbook"
            assert "-i" in cmd and "--limit" in cmd
            assert cmd[cmd.index("--limit") + 1] == host
            inv = cmd[cmd.index("-i") + 1]
            assert Path(inv).name == "inventory.ini"
            play_text = by_host[host].playbook.read_text()
            assert role in play_text and "hosts: targets" in play_text
            assert by_host[host].role == role

        # The generated inventory: web1 reached directly, app1 over a ProxyJump through web1.
        inv_text = (Path(tmp) / "inventory.ini").read_text()
        assert "[targets]" in inv_text
        lines = {ln.split()[0]: ln for ln in inv_text.splitlines() if ln and not ln.startswith("[")}
        assert "ansible_host=10.101.1.5" in lines["web1"] and "ProxyJump" not in lines["web1"]
        assert "ansible_host=10.0.1.7" in lines["app1"]
        assert "ProxyJump=ubuntu@10.101.1.5" in lines["app1"]

        # Every runner call ran from the repo root (where deploy_native/ lives).
        assert all(c["cwd"] and c["cwd"].endswith("castle-scenarios") for c in runner.calls)
    print("OK: native dispatch invokes ansible-playbook, host/role-limited, against a mock runner.")


def test_failed_apply_is_surfaced() -> None:
    """A host reported failed/unreachable in the PLAY RECAP makes the outcome not-ok."""
    req = RoleDeployRequest(
        host="app1",
        role="sudo_nopasswd_privesc",
        kind="native_config",
        inventory_path=Path("/dev/null"),
        workdir=Path(tempfile.mkdtemp()),
    )
    bad = "PLAY RECAP ***\napp1 : ok=2 changed=1 unreachable=0 failed=1\n"
    runner = _RecordingRunner(returncode=2, recap=bad)
    outcome = run_role_builder(req, runner=runner)
    assert not outcome.ok and outcome.failed_hosts == ["app1"]
    print("OK: a failed apply (PLAY RECAP failed=1) is surfaced as not-ok.")


def test_unknown_role_fails_fast() -> None:
    """A native module naming a role that doesn't exist under deploy_native/roles/ fails offline."""
    req = RoleDeployRequest(
        host="web1",
        role="does_not_exist",
        kind="native_service",
        inventory_path=Path("/dev/null"),
        workdir=Path(tempfile.mkdtemp()),
        port=8080,
    )
    try:
        run_role_builder(req, runner=_RecordingRunner())
    except Exception as exc:
        assert "not found" in str(exc)
    else:
        raise AssertionError("an unknown role should fail before shelling out")
    print("OK: an unknown role name fails fast, before any ansible run.")


def test_inventory_generation() -> None:
    """generate_inventory: direct floating host, pivoted internal host, and error paths."""
    manifest_hosts = {
        "web1": {"floating_ip": "10.101.1.5", "internal_ip": "10.0.0.5"},
        "app1": {"internal_ip": "10.0.1.7", "pivot": "web1"},
    }
    inv = generate_inventory(["web1", "app1"], manifest_hosts)
    assert "web1 ansible_host=10.101.1.5 ansible_user=ubuntu" in inv
    assert "ansible_ssh_private_key_file=~/.ssh/castle-control.pem" in inv
    assert "app1 ansible_host=10.0.1.7" in inv and "ProxyJump=ubuntu@10.101.1.5" in inv

    # An internal host with no address to reach it through is an error, not a silent bad inventory.
    try:
        generate_inventory(["ghost"], {"ghost": {"pivot": "web1"}})
    except Exception as exc:
        assert "no floating IP" in str(exc)
    else:
        raise AssertionError("a host with no reachable address should raise")
    print("OK: inventory generation handles direct, pivoted, and unreachable hosts.")


def test_image_version_banned_and_unknown_module() -> None:
    """POC mode bans image_version; an unresolvable module_id is a clear error."""
    banned = ModuleRecord(
        module_id="img:x",
        service="http",
        port=80,
        deploy_method=DeployMethod(kind="vulhub", ref="httpd/CVE-2021-41773"),
        ground_truth_exploit="curl {host}:{port}",
        success_signal="ok",
        grants="shell",
        requires="network",
    )
    # Swap its deploy method to image_version post-hoc (bypassing the vuln author) to hit the ban.
    banned.deploy_method = DeployMethod.model_construct(kind="image_version", ref="apache:2.4.49")
    lib = InMemoryModuleProvider([banned])
    scenario = _scenario()
    scenario.vulnerabilities = [scenario.vulnerabilities[0].model_copy(update={"module_id": "img:x"})]
    scenario.assets = [scenario.assets[0]]
    try:
        DeploymentAgent(lib).plan(scenario)
    except DeploymentError as exc:
        assert "image_version" in str(exc)
    else:
        raise AssertionError("image_version should be banned in POC mode")

    scenario.vulnerabilities = [scenario.vulnerabilities[0].model_copy(update={"module_id": "nope"})]
    try:
        DeploymentAgent(_library()).plan(scenario)
    except DeploymentError as exc:
        assert "not found" in str(exc)
    else:
        raise AssertionError("an unknown module_id should raise")
    print("OK: image_version ban and unknown-module errors both fire.")


def run() -> None:
    test_plan_and_manifest()
    test_write_artifacts_offline()
    test_registry_shape()
    test_native_dispatch_against_mock_runner()
    test_failed_apply_is_surfaced()
    test_unknown_role_fails_fast()
    test_inventory_generation()
    test_image_version_banned_and_unknown_module()
    print("OK: Deployment Agent + native Ansible-runner backend all pass.")


if __name__ == "__main__":
    run()
