"""Offline tests for the cloud-init boot approach (:mod:`pipeline.deploy.cloudinit`).

No network / no live OpenStack. These drive the pure generators and the Deployment Agent's
injection: the boot script's shape, the ``user_data`` the agent attaches to each Vulhub foothold
host in the Heat ``hosts`` stanza, the array generalization to multiple hosts, that AD/castle-role
hosts get no script, the one-Vulhub-module-per-host guard, and that the emitted Heat YAML
round-trips the script.

Run with:  python -m pytest pipeline/tests/test_cloudinit.py
(or:        python -m pipeline.tests.test_cloudinit)
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pipeline.deploy import DeploymentAgent, DeploymentError, deploy_scenario
from pipeline.deploy.cloudinit import vulhub_compose_script, vulhub_user_data
from pipeline.modules import ModuleLibraryProvider
from pipeline.schema.models import Scenario

_EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def _scenario(name: str) -> Scenario:
    return Scenario.model_validate(json.loads((_EXAMPLES / name).read_text(encoding="utf-8")))


# --------------------------------------------------------------------------- #
# The generators                                                               #
# --------------------------------------------------------------------------- #
def test_user_data_is_a_boot_script_that_plants_the_right_module():
    script = vulhub_user_data("httpd/CVE-2021-41773", 80)

    assert script.startswith("#!/bin/bash\n")  # cloud-init "user-data script" format
    assert "DIR='httpd/CVE-2021-41773'" in script
    assert "PORT=80\n" in script
    assert "git sparse-checkout set" in script
    assert "docker compose up -d" in script
    assert "/dev/tcp/127.0.0.1/" in script  # localhost readiness gate
    # Runs as root at boot: a stable checkout dir and a docker-start nudge.
    assert "/root/vulhub" in script
    assert "systemctl start docker" in script


def test_compose_script_markers_are_caller_supplied():
    body = vulhub_compose_script(
        "jenkins/CVE-2018-1000861",
        8080,
        ok_marker="UP",
        no_docker_marker="NODOCKER",
        timeout_marker="TIMEOUT",
        wait_attempts=3,
        wait_interval=1,
    )
    assert "PORT=8080\n" in body
    assert "echo UP" in body and "echo TIMEOUT" in body and "NODOCKER" in body
    assert "seq 1 3" in body  # wait attempts flow through
    assert not body.startswith("#!")  # the shared body carries no shebang; the wrapper adds it


# --------------------------------------------------------------------------- #
# Deployment Agent injection                                                   #
# --------------------------------------------------------------------------- #
def test_every_vulhub_host_gets_user_data_and_the_array_generalizes():
    # The pivot slice places a Vulhub module on *two* separate hosts.
    plan = DeploymentAgent(ModuleLibraryProvider()).plan(_scenario("scenario_linux_pivot.json"))
    hosts = plan.heat["hosts"]

    web = hosts["web1"]["user_data"]
    assert web.startswith("#!/bin/bash\n")
    assert "DIR='httpd/CVE-2021-41773'" in web and "PORT=80\n" in web

    app = hosts["app1"]["user_data"]
    assert app.startswith("#!/bin/bash\n")
    assert "DIR='jenkins/CVE-2018-1000861'" in app and "PORT=8080\n" in app


def test_castle_role_and_domain_hosts_get_no_user_data():
    # The Apache-to-domain-admin slice: only the web foothold is Vulhub; wks/ca/dc are AD roles.
    plan = DeploymentAgent(ModuleLibraryProvider()).plan(
        _scenario("scenario_apache_to_domain_admin.json")
    )
    hosts = plan.heat["hosts"]

    assert "user_data" in hosts["web1"]
    for domain_host in ("wks1", "ca1", "dc1"):
        assert "user_data" not in hosts[domain_host]


def test_two_vulhub_modules_on_one_host_is_rejected():
    scenario = _scenario("scenario_linux_pivot.json")
    # Force both Vulhub vulns onto web1: their composes would collide on a container port and the
    # second boot script would clobber the first's user_data.
    for asset in scenario.assets:
        asset.host = "web1"

    with pytest.raises(DeploymentError, match="one Vulhub module per foothold host"):
        DeploymentAgent(ModuleLibraryProvider()).plan(scenario)


def test_emitted_heat_yaml_round_trips_user_data(tmp_path):
    written = deploy_scenario(
        _scenario("scenario_linux_pivot.json"), ModuleLibraryProvider(), tmp_path
    )
    heat_text = written["heat"].read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(heat_text)
        assert loaded["hosts"]["web1"]["user_data"].startswith("#!/bin/bash")
        assert "httpd/CVE-2021-41773" in loaded["hosts"]["web1"]["user_data"]
        assert "jenkins/CVE-2018-1000861" in loaded["hosts"]["app1"]["user_data"]
    except ImportError:  # no PyYAML: at least confirm the script text survived serialization
        assert "user_data" in heat_text
        assert "httpd/CVE-2021-41773" in heat_text


def run() -> None:
    test_user_data_is_a_boot_script_that_plants_the_right_module()
    test_compose_script_markers_are_caller_supplied()
    test_every_vulhub_host_gets_user_data_and_the_array_generalizes()
    test_castle_role_and_domain_hosts_get_no_user_data()
    test_two_vulhub_modules_on_one_host_is_rejected()
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        test_emitted_heat_yaml_round_trips_user_data(Path(tmp))
    print("OK: cloud-init emits a boot script per Vulhub foothold host, generalizes to an array "
          "of hosts, leaves AD/castle-role hosts untouched, rejects two Vulhub modules on one "
          "host, and round-trips the script through the emitted Heat YAML.")


if __name__ == "__main__":
    run()
