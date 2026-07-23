"""Offline tests for the post-deploy service seeder (:mod:`pipeline.deploy.seeding`).

No network / no live OpenStack. The SSH transport and OpenStack address discovery are both
behind injectable seams, so these tests drive the orchestration against mocks: the SSH command
the seeder builds (direct vs ProxyJump), the on-host seed script piped to it, success/failure
parsing from the script's markers, the internal-address resolver, and the unroutable-host path.

Run with:  python -m pytest pipeline/tests/test_seeding.py
(or:        python -m pipeline.tests.test_seeding)
"""

from __future__ import annotations

import subprocess
from typing import List, Optional

import pytest

from pipeline.deploy.seeding import (
    AddressResolver,
    HostAddress,
    OpenStackAddressResolver,
    SeedError,
    ServiceSeeder,
)
from pipeline.modules import ModuleLibraryProvider


class _StubResolver(AddressResolver):
    def __init__(self, mapping):
        self._mapping = mapping

    def resolve(self, hosts):
        return {h: self._mapping.get(h, HostAddress()) for h in hosts}


class _RecordingRunner:
    """A CommandRunner stub: records each call and returns a canned CompletedProcess by host IP."""

    def __init__(self, stdout_by_target: Optional[dict] = None, default_stdout: str = "SEED_PORT_OPEN"):
        self.calls: List[dict] = []
        self._stdout_by_target = stdout_by_target or {}
        self._default = default_stdout

    def __call__(self, command, *, input=None, capture_output=True, text=True, timeout=None):
        self.calls.append({"command": command, "input": input, "timeout": timeout})
        target = command[command.index("bash") - 1]  # "user@ip" just before "bash -s"
        stdout = self._stdout_by_target.get(target, self._default)
        return subprocess.CompletedProcess(args=command, returncode=0, stdout=stdout, stderr="")


# Apache foothold on the floating-IP host; Jenkins pivot on the internal host. Both are real
# modules in the bundled seed library, so their ports (80 / 8080) come from the library.
def _manifest() -> dict:
    return {
        "stack_name": "kw-castle19_pivot",
        "hosts": {
            "web1": {"floating_ip": "10.101.1.91"},
            "app1": {"floating_ip": None},
        },
        "module_artifacts": [
            {
                "vuln_id": "v_foothold",
                "module_id": "vulhub:apache:cve-2021-41773",
                "host": "web1",
                "kind": "vulhub",
                "vulhub_dir": "httpd/CVE-2021-41773",
            },
            {
                "vuln_id": "v_pivot",
                "module_id": "vulhub:jenkins:cve-2018-1000861",
                "host": "app1",
                "kind": "vulhub",
                "vulhub_dir": "jenkins/CVE-2018-1000861",
            },
        ],
    }


def _seeder(runner, resolver=None) -> ServiceSeeder:
    return ServiceSeeder(
        ModuleLibraryProvider(),
        key_path="~/.ssh/castle-control.pem",
        user="ubuntu",
        resolver=resolver or _StubResolver({"app1": HostAddress(fixed="10.19.10.10")}),
        runner=runner,
    )


def _command_for(calls, port_marker: int):
    """The recorded SSH call whose piped script targets ``port_marker``."""
    for call in calls:
        if f"PORT={port_marker}\n" in call["input"]:
            return call
    raise AssertionError(f"no seed call for port {port_marker}")


def test_floating_host_seeded_directly_and_internal_via_proxyjump():
    runner = _RecordingRunner()
    result = _seeder(runner).seed(_manifest())

    assert result.ok
    assert {o.host: o.ok for o in result.outcomes} == {"web1": True, "app1": True}

    web = _command_for(runner.calls, 80)["command"]
    assert "ubuntu@10.101.1.91" in web
    assert "-J" not in web  # the floating-IP host is reached directly, no jump

    app = _command_for(runner.calls, 8080)["command"]
    assert "ubuntu@10.19.10.10" in app
    assert "-J" in app and app[app.index("-J") + 1] == "ubuntu@10.101.1.91"


def test_seed_script_clones_the_right_vulhub_dir_and_waits_on_the_port():
    runner = _RecordingRunner()
    _seeder(runner).seed(_manifest())

    script = _command_for(runner.calls, 80)["input"]
    assert "DIR='httpd/CVE-2021-41773'" in script
    assert "git sparse-checkout set" in script
    assert "docker compose up -d" in script
    assert "/dev/tcp/127.0.0.1/" in script  # localhost readiness gate


def test_key_is_expanded_and_passed_to_ssh():
    runner = _RecordingRunner()
    _seeder(runner).seed(_manifest())
    web = _command_for(runner.calls, 80)["command"]
    key = web[web.index("-i") + 1]
    assert key.endswith("/.ssh/castle-control.pem") and "~" not in key


def test_port_timeout_is_reported_as_failure():
    runner = _RecordingRunner(default_stdout="SEED_PORT_TIMEOUT")
    result = _seeder(runner).seed(_manifest())
    assert not result.ok
    assert all(not o.ok for o in result.outcomes)
    assert "never answered" in result.outcomes[0].detail


def test_missing_docker_is_reported_as_failure():
    runner = _RecordingRunner(default_stdout="SEED_NO_DOCKER")
    result = _seeder(runner).seed(_manifest())
    assert not result.ok
    assert "docker not present" in result.outcomes[0].detail


def test_internal_host_without_a_bastion_is_unroutable():
    # No floating IP anywhere in the manifest -> nothing to ProxyJump through.
    manifest = _manifest()
    manifest["hosts"] = {"app1": {"floating_ip": None}}
    manifest["module_artifacts"] = [manifest["module_artifacts"][1]]  # just the internal jenkins
    runner = _RecordingRunner()
    result = _seeder(runner).seed(manifest)
    assert not result.ok
    assert "no floating-IP bastion" in result.outcomes[0].detail
    assert runner.calls == []  # never even attempted an SSH


def test_no_vulhub_artifacts_is_a_clean_no_op():
    manifest = _manifest()
    manifest["module_artifacts"] = [
        {"vuln_id": "v", "module_id": "castle_role:dc:dcsync", "host": "dc1", "kind": "castle_role"}
    ]
    result = _seeder(_RecordingRunner()).seed(manifest)
    assert result.outcomes == []
    assert not result.ok  # ok requires at least one successful seed


class _FakeServer:
    def __init__(self, name, addresses):
        self.name = name
        self.addresses = addresses


class _FakeConnection:
    """Mimics the openstacksdk connection shape the resolver consumes."""

    def __init__(self, servers):
        self.compute = type("Compute", (), {"servers": lambda _self: iter(servers)})()


def test_address_resolver_classifies_by_openstack_type_not_ip_range():
    # web1's floating IP (10.101.1.91) is itself inside 10/8 — a range heuristic would miss it;
    # the type field is the source of truth.
    servers = [
        _FakeServer(
            "kw_web1_xyz",
            {
                "enterprise": [
                    {"addr": "10.19.0.11", "OS-EXT-IPS:type": "fixed"},
                    {"addr": "10.101.1.91", "OS-EXT-IPS:type": "floating"},
                ]
            },
        ),
        _FakeServer(
            "kw_app1_xyz",
            {
                "engineering": [{"addr": "10.19.10.10", "OS-EXT-IPS:type": "fixed"}],
                "control": [{"addr": "10.19.0.10", "OS-EXT-IPS:type": "fixed"}],
            },
        ),
    ]
    resolver = OpenStackAddressResolver(connect=lambda: _FakeConnection(servers))
    addrs = resolver.resolve(["web1", "app1"])
    assert addrs["web1"].floating == "10.101.1.91"
    assert addrs["web1"].fixed == "10.19.0.11"
    assert addrs["app1"].floating is None
    assert addrs["app1"].fixed == "10.19.10.10"


def test_address_resolver_raises_seed_error_when_listing_fails():
    class _Boom:
        def __init__(self):
            self.compute = type(
                "C", (), {"servers": lambda _s: (_ for _ in ()).throw(RuntimeError("no auth"))}
            )()

    with pytest.raises(SeedError):
        OpenStackAddressResolver(connect=lambda: _Boom()).resolve(["web1"])


def run() -> None:
    test_floating_host_seeded_directly_and_internal_via_proxyjump()
    test_seed_script_clones_the_right_vulhub_dir_and_waits_on_the_port()
    test_key_is_expanded_and_passed_to_ssh()
    test_port_timeout_is_reported_as_failure()
    test_missing_docker_is_reported_as_failure()
    test_internal_host_without_a_bastion_is_unroutable()
    test_no_vulhub_artifacts_is_a_clean_no_op()
    test_address_resolver_classifies_by_openstack_type_not_ip_range()
    test_address_resolver_raises_seed_error_when_listing_fails()
    print("OK: service seeder builds the right direct/ProxyJump SSH commands, pipes a seed "
          "script that clones the correct vulhub dir and waits on the port, parses success "
          "and failure markers, flags unroutable internal hosts, and resolves CLI addresses.")


if __name__ == "__main__":
    run()
