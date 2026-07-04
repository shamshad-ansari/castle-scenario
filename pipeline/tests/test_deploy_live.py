"""Offline tests for the live-deploy wrapper (:mod:`pipeline.deploy.openstack`).

No network / no live OpenStack. The ``configure-vms.py`` call and the ``openstack`` CLI are
both behind injectable seams, so these tests drive the orchestration against mocks: the command
the wrapper builds, the floating-IP write-back into the manifest, the CLI-output parser, and the
error paths (missing castle-vm script, missing cloud-config, non-zero deploy exit).

Run with:  python -m pytest pipeline/tests/test_deploy_live.py
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from pipeline.deploy.openstack import (
    CastleVmDeployer,
    FloatingIpResolver,
    LiveDeployError,
    OpenStackCliFloatingIpResolver,
    _is_provision_only_failure,
    _unreachable_hosts,
)


class _StubResolver(FloatingIpResolver):
    def __init__(self, mapping, internal=None):
        self._mapping = mapping
        self._internal = internal or {}

    def resolve(self, hosts):
        return {h: self._mapping.get(h) for h in hosts}

    def resolve_internal(self, hosts):
        return {h: self._internal.get(h) for h in hosts}


def _ok(*_a, **_k):
    return subprocess.CompletedProcess(args=[], returncode=0, stdout="deployed", stderr="")


def _fake_castle_vm(root: Path) -> Path:
    """A minimal castle-vm checkout: the script and a backing cloud-config JSON."""
    castle = root / "castle-vm"
    (castle / "docker-code" / "Config" / "cloud-config").mkdir(parents=True)
    (castle / "configure-vms.py").write_text("# stub\n", encoding="utf-8")
    (castle / "docker-code" / "Config" / "cloud-config" / "vandy-kw.json").write_text(
        json.dumps({"image_map": {}, "flavor_map": {}}), encoding="utf-8"
    )
    return castle


def _staged_manifest(root: Path) -> Path:
    """A written deployment area: manifest + the staged Heat template next to it."""
    out = root / "out" / "apache-to-domain-admin"
    (out / "Config" / "heat").mkdir(parents=True)
    (out / "Config" / "heat" / "cyberfortress-enterprise.yaml").write_text(
        "type: generator\n", encoding="utf-8"
    )
    manifest = {
        "scenario_id": "apache-to-domain-admin",
        "stack_name": "apache-to-domain-admin",
        "base_template": "cyberfortress-enterprise",
        "cloud_config": "vandy-kw",
        "hosts": {"web1": {"floating_ip": None}},
        "module_artifacts": [],
    }
    path = out / "deployment_manifest.json"
    path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return path


def test_builds_configure_vms_command(tmp_path: Path) -> None:
    castle = _fake_castle_vm(tmp_path)
    manifest_path = _staged_manifest(tmp_path)
    seen = {}

    def runner(command, **kwargs):
        seen["command"] = command
        seen["cwd"] = kwargs.get("cwd")
        return _ok()

    deployer = CastleVmDeployer(
        castle,
        resolver=_StubResolver({"web1": "203.0.113.10"}),
        runner=runner,
        project_name="kw-test1",
    )
    result = deployer.deploy(manifest_path)

    cmd = seen["command"]
    assert cmd[0].endswith("configure-vms.py")
    assert "--setup" in cmd and cmd[cmd.index("--setup") + 1] == "castle"
    assert "--deploy" in cmd and "--provision" in cmd
    assert cmd[cmd.index("--project-name") + 1] == "kw-test1"
    assert cmd[cmd.index("--template-name") + 1].endswith("cyberfortress-enterprise.yaml")
    assert cmd[cmd.index("--cloud-config") + 1].endswith("vandy-kw.json")
    assert seen["cwd"] == str(castle)
    assert result.returncode == 0


def test_floating_ips_written_back(tmp_path: Path) -> None:
    castle = _fake_castle_vm(tmp_path)
    manifest_path = _staged_manifest(tmp_path)

    deployer = CastleVmDeployer(
        castle,
        resolver=_StubResolver({"web1": "203.0.113.10"}),
        runner=_ok,
        project_name="kw-test1",
    )
    result = deployer.deploy(manifest_path)

    assert result.floating_ips == {"web1": "203.0.113.10"}
    written = json.loads(manifest_path.read_text())
    assert written["hosts"]["web1"]["floating_ip"] == "203.0.113.10"


def test_internal_ips_written_back(tmp_path: Path) -> None:
    castle = _fake_castle_vm(tmp_path)
    # A manifest with a pivoted internal host (app1) reached through the foothold (web1).
    out = manifest_path = _staged_manifest(tmp_path)
    manifest = json.loads(out.read_text())
    manifest["hosts"] = {
        "web1": {"floating_ip": None, "internal_ip": None},
        "app1": {"internal_ip": None, "pivot": "web1"},
    }
    out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    deployer = CastleVmDeployer(
        castle,
        resolver=_StubResolver(
            {"web1": "203.0.113.10"}, internal={"web1": "10.0.5.10", "app1": "10.0.6.20"}
        ),
        runner=_ok,
        project_name="kw-test1",
    )
    deployer.deploy(manifest_path)

    written = json.loads(manifest_path.read_text())
    # The foothold keeps its floating IP; the internal host keeps its pivot and gains a routable
    # internal_ip the Evaluation Agent can forward to.
    assert written["hosts"]["web1"]["floating_ip"] == "203.0.113.10"
    assert written["hosts"]["app1"]["internal_ip"] == "10.0.6.20"
    assert written["hosts"]["app1"]["pivot"] == "web1"


def test_provision_can_be_disabled(tmp_path: Path) -> None:
    castle = _fake_castle_vm(tmp_path)
    manifest_path = _staged_manifest(tmp_path)
    seen = {}

    def runner(command, **kwargs):
        seen["command"] = command
        return _ok()

    CastleVmDeployer(
        castle, resolver=_StubResolver({}), runner=runner, provision=False, project_name="kw-test1"
    ).deploy(manifest_path)
    assert "--provision" not in seen["command"]


def test_project_name_without_trailing_digit_raises(tmp_path: Path) -> None:
    castle = _fake_castle_vm(tmp_path)
    manifest_path = _staged_manifest(tmp_path)

    # 'kw-test' has no trailing digit, so castle-vm cannot derive a network number; the wrapper
    # must catch this before invoking configure-vms.py (the runner should never be called).
    def runner(*_a, **_k):  # pragma: no cover - must not run
        raise AssertionError("configure-vms.py should not be invoked")

    deployer = CastleVmDeployer(
        castle, resolver=_StubResolver({}), runner=runner, project_name="kw-test"
    )
    with pytest.raises(LiveDeployError, match="no trailing digit"):
        deployer.deploy(manifest_path)


def test_nonzero_deploy_raises(tmp_path: Path) -> None:
    castle = _fake_castle_vm(tmp_path)
    manifest_path = _staged_manifest(tmp_path)

    def failing(*_a, **_k):
        return subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="heat boom")

    deployer = CastleVmDeployer(
        castle, resolver=_StubResolver({}), runner=failing, project_name="kw-test1"
    )
    with pytest.raises(LiveDeployError, match="configure-vms.py exited 1"):
        deployer.deploy(manifest_path)


def test_missing_cloud_config_raises(tmp_path: Path) -> None:
    castle = _fake_castle_vm(tmp_path)
    manifest_path = _staged_manifest(tmp_path)
    # Point the manifest at a cloud-config with no backing JSON.
    manifest = json.loads(manifest_path.read_text())
    manifest["cloud_config"] = "does-not-exist"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    deployer = CastleVmDeployer(castle, resolver=_StubResolver({}), runner=_ok)
    with pytest.raises(LiveDeployError, match="cloud-config 'does-not-exist' not found"):
        deployer.deploy(manifest_path)


def test_missing_script_raises(tmp_path: Path) -> None:
    manifest_path = _staged_manifest(tmp_path)
    deployer = CastleVmDeployer(tmp_path / "nope", resolver=_StubResolver({}), runner=_ok)
    with pytest.raises(LiveDeployError, match="deploy script not found"):
        deployer.deploy(manifest_path)


# A trimmed sample of the ansible output a wait-for-hosts SSH timeout produces.
_WAIT_FOR_HOSTS_FAILURE = """
TASK [wait for connection] *****************************************************
ok: [web1]
fatal: [dc1]: UNREACHABLE! => {"changed": false, "msg": "timed out"}
fatal: [ca1]: FAILED! => {"changed": false, "msg": "timed out waiting for ssh"}

PLAY RECAP *********************************************************************
web1                       : ok=5    changed=2    unreachable=0    failed=0
dc1                        : ok=0    changed=0    unreachable=1    failed=0
ca1                        : ok=1    changed=0    unreachable=0    failed=1

BUILD FAILED in 32m
""".strip()


def test_unreachable_hosts_parses_fatal_and_recap() -> None:
    hosts = _unreachable_hosts(_WAIT_FOR_HOSTS_FAILURE)
    assert hosts == ["ca1", "dc1"]  # sorted; web1 stayed reachable


def test_unreachable_hosts_empty_on_clean_output() -> None:
    assert _unreachable_hosts("BUILD SUCCESSFUL in 18m\n") == []


def test_failure_surfaces_unreachable_hosts(tmp_path: Path) -> None:
    castle = _fake_castle_vm(tmp_path)
    manifest_path = _staged_manifest(tmp_path)

    def failing(*_a, **_k):
        return subprocess.CompletedProcess(
            args=[], returncode=2, stdout=_WAIT_FOR_HOSTS_FAILURE, stderr=""
        )

    deployer = CastleVmDeployer(
        castle, resolver=_StubResolver({}), runner=failing, project_name="kw-test1"
    )
    with pytest.raises(LiveDeployError) as excinfo:
        deployer.deploy(manifest_path)
    message = str(excinfo.value)
    assert "configure-vms.py exited 2" in message
    assert "dc1" in message and "ca1" in message
    assert "wait-for-hosts" in message


# castle-vm's docker role dies here on the OpenStack path (the FileNotFoundError on the
# compose.yml only the docker-compose-cluster backend generates). The Heat stack built fine.
_DOCKER_ROLE_FAILURE = """
> Task :Deploy:build
BUILD SUCCESSFUL
> Task :RoleBasedProvisioning:docker:stage FAILED

FAILURE: Build failed with an exception.

* What went wrong:
Execution failed for task ':RoleBasedProvisioning:docker:stage'.
> java.io.FileNotFoundException: Config/heat-generated/kw-castle19_cyberfortress-enterprise_compose.yml

BUILD FAILED in 41s
""".strip()

# A Heat stack-create failure: the VMs never came up, so this stays fatal even when seeding.
_STACK_CREATE_FAILURE = """
> Task :Deploy:build FAILED
Stack kw-castle19_cyberfortress-enterprise_hosts CREATE_FAILED

FAILURE: Build failed with an exception.
* What went wrong:
Execution failed for task ':Deploy:build'.

BUILD FAILED in 6m
""".strip()


def test_is_provision_only_failure_classifies() -> None:
    assert _is_provision_only_failure(_DOCKER_ROLE_FAILURE) is True
    assert _is_provision_only_failure(_STACK_CREATE_FAILURE) is False
    # No identifiable failed task -> treated as fatal (not provision-only).
    assert _is_provision_only_failure("BUILD FAILED in 2s") is False


def test_provision_failure_tolerated_when_seeding(tmp_path: Path) -> None:
    castle = _fake_castle_vm(tmp_path)
    manifest_path = _staged_manifest(tmp_path)

    def failing(*_a, **_k):
        return subprocess.CompletedProcess(
            args=[], returncode=1, stdout=_DOCKER_ROLE_FAILURE, stderr=""
        )

    deployer = CastleVmDeployer(
        castle,
        resolver=_StubResolver({"web1": "203.0.113.10"}),
        runner=failing,
        provision_optional=True,
        project_name="kw-test1",
    )
    result = deployer.deploy(manifest_path)

    # The docker-role failure did not abort: the stack is treated as built and floating IPs are
    # still captured so the caller can seed, with the provisioning failure surfaced, not swallowed.
    assert result.provision_failed is True
    assert "docker:stage" in result.provision_error
    assert result.floating_ips == {"web1": "203.0.113.10"}
    assert json.loads(manifest_path.read_text())["hosts"]["web1"]["floating_ip"] == "203.0.113.10"


def test_stack_build_failure_stays_fatal_even_when_seeding(tmp_path: Path) -> None:
    castle = _fake_castle_vm(tmp_path)
    manifest_path = _staged_manifest(tmp_path)

    def failing(*_a, **_k):
        return subprocess.CompletedProcess(
            args=[], returncode=1, stdout=_STACK_CREATE_FAILURE, stderr=""
        )

    deployer = CastleVmDeployer(
        castle,
        resolver=_StubResolver({}),
        runner=failing,
        provision_optional=True,
        project_name="kw-test1",
    )
    with pytest.raises(LiveDeployError, match="configure-vms.py exited 1"):
        deployer.deploy(manifest_path)


def test_provision_failure_still_fatal_without_optional(tmp_path: Path) -> None:
    castle = _fake_castle_vm(tmp_path)
    manifest_path = _staged_manifest(tmp_path)

    def failing(*_a, **_k):
        return subprocess.CompletedProcess(
            args=[], returncode=1, stdout=_DOCKER_ROLE_FAILURE, stderr=""
        )

    # Default provision_optional=False (e.g. --no-seed): a provisioning failure remains fatal.
    deployer = CastleVmDeployer(
        castle, resolver=_StubResolver({}), runner=failing, project_name="kw-test1"
    )
    with pytest.raises(LiveDeployError, match="docker:stage"):
        deployer.deploy(manifest_path)


def _server_and_floating_runner(servers, floating_ips):
    """A stub CLI that answers both `server list` and `floating ip list` by inspecting argv."""

    def runner(cmd, *_a, **_k):
        payload = floating_ips if "floating" in cmd else servers
        return subprocess.CompletedProcess(
            args=[], returncode=0, stdout=json.dumps(payload), stderr=""
        )

    return runner


def test_cli_resolver_selects_neutron_floating_ip() -> None:
    # Mirrors the kw-castle19 lab: the whole cloud is RFC1918, so the floating IP (10.101.1.99)
    # can't be told from the fixed ones by shape — neutron's floating-IP list is the authority.
    servers = [
        {
            "Name": "apache-to-internal-pivot-web1-x7",
            "Networks": {
                "control-network": ["10.19.0.11", "10.101.1.99"],
                "enterprise-network": ["10.19.20.10"],
            },
        },
        {
            "Name": "apache-to-internal-pivot-app1-q2",
            "Networks": {"control-network": ["10.19.0.10"], "engineering-network": ["10.19.10.10"]},
        },
    ]
    floating_ips = [
        {"Floating IP Address": "10.101.1.99", "Fixed IP Address": "10.19.0.11"},  # web1's
        {"Floating IP Address": "10.101.1.67", "Fixed IP Address": "10.13.0.16"},  # another tenant
    ]

    resolver = OpenStackCliFloatingIpResolver(
        runner=_server_and_floating_runner(servers, floating_ips)
    )
    out = resolver.resolve(["web1", "app1", "ghost"])
    assert out["web1"] == "10.101.1.99"  # RFC1918, but neutron says it is floating
    assert out["app1"] is None  # internal-only pivot target, no floating IP
    assert out["ghost"] is None  # no matching server


def test_cli_resolver_falls_back_to_non_private_when_no_floating_list() -> None:
    # Clouds with public floating IPs where the floating-ip list is unavailable: pick non-RFC1918.
    servers = [
        {"Name": "apache-to-domain-admin-web1-x7", "Networks": {"enterprise": ["10.0.0.5", "203.0.113.10"]}},
        {"Name": "apache-to-domain-admin-dc1-q2", "Networks": {"security": ["10.0.2.9"]}},
    ]

    def runner(cmd, *_a, **_k):
        if "floating" in cmd:  # neutron list unavailable -> empty, triggers the fallback
            return subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="forbidden")
        return subprocess.CompletedProcess(args=[], returncode=0, stdout=json.dumps(servers), stderr="")

    resolver = OpenStackCliFloatingIpResolver(runner=runner)
    out = resolver.resolve(["web1", "dc1", "ghost"])
    assert out["web1"] == "203.0.113.10"  # the non-private address
    assert out["dc1"] is None  # only a private fixed IP
    assert out["ghost"] is None  # no matching server


def test_cli_resolver_surfaces_cli_failure() -> None:
    def runner(*_a, **_k):
        return subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="no creds")

    resolver = OpenStackCliFloatingIpResolver(runner=runner)
    with pytest.raises(LiveDeployError, match="server list` failed"):
        resolver.resolve(["web1"])


def run() -> None:
    import tempfile

    for fn in (
        test_cli_resolver_selects_neutron_floating_ip,
        test_cli_resolver_falls_back_to_non_private_when_no_floating_list,
        test_cli_resolver_surfaces_cli_failure,
        test_unreachable_hosts_parses_fatal_and_recap,
        test_unreachable_hosts_empty_on_clean_output,
        test_is_provision_only_failure_classifies,
    ):
        fn()
    for fn in (
        test_builds_configure_vms_command,
        test_floating_ips_written_back,
        test_internal_ips_written_back,
        test_provision_can_be_disabled,
        test_project_name_without_trailing_digit_raises,
        test_nonzero_deploy_raises,
        test_failure_surfaces_unreachable_hosts,
        test_provision_failure_tolerated_when_seeding,
        test_stack_build_failure_stays_fatal_even_when_seeding,
        test_provision_failure_still_fatal_without_optional,
        test_missing_cloud_config_raises,
        test_missing_script_raises,
    ):
        with tempfile.TemporaryDirectory() as d:
            fn(Path(d))
    print("OK: live-deploy wrapper builds the configure-vms command, writes floating IPs back "
          "into the manifest, parses the openstack CLI, and reports failures clearly.")


if __name__ == "__main__":
    run()
