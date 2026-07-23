"""Offline tests for the local docker-compose deploy backend (:mod:`pipeline.deploy.local`).

No docker / no git / no network. The git + docker calls are behind the injectable
``CommandRunner`` seam and the port-readiness check behind ``probe``/``sleep``, so these tests
drive the orchestration against mocks: the compose commands the backend builds (project per
module, base + dynamic-port override), the ``!override`` it writes to dodge host-port collisions,
the published-port discovery from ``docker compose ps`` JSON, the manifest write-back
(``127.0.0.1`` + ``port_map``), the failure paths, and the small parsing helpers.

Run with:  python -m pytest pipeline/tests/test_local.py
(or:        python -m pipeline.tests.test_local)
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import List

from pipeline.deploy.local import (
    LocalComposeDeployer,
    _pick_published,
    _project_name,
    _publishers,
)
from pipeline.modules import ModuleLibraryProvider

# The two Vulhub modules of the all-Linux pivot slice. Both pin host 8080 in their real composes
# (httpd 8080:80, jenkins 8080:8080) — the collision the dynamic-port override exists to dodge.
_HTTPD = ("web1", "vulhub:apache:cve-2021-41773", "httpd/CVE-2021-41773", 80)
_JENKINS = ("app1", "vulhub:jenkins:cve-2018-1000861", "jenkins/CVE-2018-1000861", 8080)

# Host port docker "assigns" per module in the fake `ps` output.
_DYNAMIC = {80: 50080, 8080: 50808}


def _ok(stdout: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=[], returncode=0, stdout=stdout, stderr="")


class _FakeRunner:
    """Mocks git + docker: records calls and answers config/ps by the compose dir in ``cwd``."""

    def __init__(self, *, up_rc: int = 0, ps_publishers: bool = True):
        self.calls: List[dict] = []
        self._up_rc = up_rc
        self._ps_publishers = ps_publishers

    def __call__(self, command, *, cwd=None, capture_output=True, text=True, timeout=None):
        self.calls.append({"command": command, "cwd": cwd})
        port = 80 if (cwd and "httpd" in cwd) else 8080
        if command[:2] == ["git", "clone"] or "sparse-checkout" in command:
            return _ok()
        if "config" in command:
            return _ok(json.dumps(
                {"services": {"web": {"ports": [{"target": port, "published": "8080", "protocol": "tcp"}]}}}
            ))
        if "up" in command:
            return subprocess.CompletedProcess(args=[], returncode=self._up_rc,
                                               stdout="", stderr="boom" if self._up_rc else "")
        if "ps" in command:
            pubs = [{"URL": "0.0.0.0", "TargetPort": port, "PublishedPort": _DYNAMIC[port], "Protocol": "tcp"}]
            entry = {"Service": "web", "Publishers": pubs if self._ps_publishers else []}
            return _ok(json.dumps([entry]))
        return _ok()


def _workdir_with_composes(root: Path, *modules) -> Path:
    """A working area holding the (normally sparse-checked-out) Vulhub compose dirs."""
    for _host, _mid, vulhub_dir, _port in modules:
        d = root / "vulhub" / vulhub_dir
        d.mkdir(parents=True)
        (d / "docker-compose.yml").write_text("services: {web: {}}\n", encoding="utf-8")
    return root


def _manifest(path: Path, *modules) -> Path:
    manifest = {
        "scenario_id": "apache-to-internal-pivot",
        "stack_name": "apache-to-internal-pivot",
        "hosts": {},
        "module_artifacts": [
            {"vuln_id": f"v_{i}", "module_id": mid, "host": host, "kind": "vulhub", "vulhub_dir": d}
            for i, (host, mid, d, _p) in enumerate(modules)
        ],
    }
    path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return path


def _deployer(runner, workdir) -> LocalComposeDeployer:
    return LocalComposeDeployer(
        ModuleLibraryProvider(),
        workdir=workdir,
        runner=runner,
        probe=lambda _port: True,   # port answers immediately
        sleep=lambda _s: None,
        port_wait_attempts=3,
    )


def _compose_up(calls, project: str):
    for call in calls:
        cmd = call["command"]
        if "up" in cmd and "-p" in cmd and cmd[cmd.index("-p") + 1] == project:
            return cmd
    raise AssertionError(f"no compose up for project {project}")


def test_up_brings_services_up_and_writes_port_map(tmp_path: Path) -> None:
    workdir = _workdir_with_composes(tmp_path / "work", _HTTPD, _JENKINS)
    manifest_path = _manifest(tmp_path / "m.json", _HTTPD, _JENKINS)

    result = _deployer(_FakeRunner(), workdir).up(manifest_path)

    assert result.ok
    assert result.port_maps() == {"web1": {80: 50080}, "app1": {8080: 50808}}

    written = json.loads(manifest_path.read_text())
    # Both hosts now resolve to localhost with the dynamically-published port recorded.
    assert written["hosts"]["web1"] == {"floating_ip": "127.0.0.1", "port_map": {"80": 50080}}
    assert written["hosts"]["app1"] == {"floating_ip": "127.0.0.1", "port_map": {"8080": 50808}}


def test_up_uses_project_per_module_and_dynamic_port_override(tmp_path: Path) -> None:
    workdir = _workdir_with_composes(tmp_path / "work", _HTTPD, _JENKINS)
    manifest_path = _manifest(tmp_path / "m.json", _HTTPD, _JENKINS)
    runner = _FakeRunner()

    _deployer(runner, workdir).up(manifest_path)

    # A distinct compose project per (host, dir) keeps the two colliding composes apart.
    web = _compose_up(runner.calls, "castle-web1-httpd-cve-2021-41773")
    app = _compose_up(runner.calls, "castle-app1-jenkins-cve-2018-1000861")
    # Base compose + our generated override are both passed.
    assert web.count("-f") == 2 and app.count("-f") == 2

    override = workdir / "vulhub" / "httpd/CVE-2021-41773" / "castle-local.override.yml"
    body = override.read_text()
    assert "ports: !override" in body and '- "80"' in body  # republished on a dynamic host port


def test_no_vulhub_artifacts_is_a_clean_no_op(tmp_path: Path) -> None:
    manifest_path = tmp_path / "m.json"
    manifest_path.write_text(json.dumps({
        "hosts": {},
        "module_artifacts": [
            {"vuln_id": "v", "module_id": "castle_role:dc:dcsync", "host": "dc1", "kind": "castle_role"}
        ],
    }), encoding="utf-8")
    runner = _FakeRunner()

    result = _deployer(runner, tmp_path / "work").up(manifest_path)

    assert result.outcomes == []
    assert not result.ok
    assert runner.calls == []  # never even cloned Vulhub
    assert json.loads(manifest_path.read_text())["hosts"] == {}  # manifest untouched


def test_compose_up_failure_is_reported(tmp_path: Path) -> None:
    workdir = _workdir_with_composes(tmp_path / "work", _HTTPD)
    manifest_path = _manifest(tmp_path / "m.json", _HTTPD)

    result = _deployer(_FakeRunner(up_rc=1), workdir).up(manifest_path)

    assert not result.ok
    assert "docker compose up failed" in result.outcomes[0].detail
    # A failed service leaves no address behind in the manifest.
    assert "web1" not in json.loads(manifest_path.read_text())["hosts"]


def test_missing_published_port_is_reported(tmp_path: Path) -> None:
    workdir = _workdir_with_composes(tmp_path / "work", _HTTPD)
    manifest_path = _manifest(tmp_path / "m.json", _HTTPD)

    result = _deployer(_FakeRunner(ps_publishers=False), workdir).up(manifest_path)

    assert not result.ok
    assert "no host port maps" in result.outcomes[0].detail


def test_port_that_never_answers_fails(tmp_path: Path) -> None:
    workdir = _workdir_with_composes(tmp_path / "work", _HTTPD)
    manifest_path = _manifest(tmp_path / "m.json", _HTTPD)
    deployer = LocalComposeDeployer(
        ModuleLibraryProvider(), workdir=workdir, runner=_FakeRunner(),
        probe=lambda _port: False, sleep=lambda _s: None, port_wait_attempts=2,
    )

    result = deployer.up(manifest_path)

    assert not result.ok
    assert "never answered" in result.outcomes[0].detail


def test_down_tears_down_each_project(tmp_path: Path) -> None:
    workdir = _workdir_with_composes(tmp_path / "work", _HTTPD, _JENKINS)
    manifest_path = _manifest(tmp_path / "m.json", _HTTPD, _JENKINS)
    runner = _FakeRunner()

    _deployer(runner, workdir).down(manifest_path)

    downs = [c["command"] for c in runner.calls if "down" in c["command"]]
    projects = {cmd[cmd.index("-p") + 1] for cmd in downs}
    assert projects == {"castle-web1-httpd-cve-2021-41773", "castle-app1-jenkins-cve-2018-1000861"}
    assert all("-v" in cmd for cmd in downs)


# -- parsing / naming helpers ------------------------------------------------ #
def test_publishers_parses_array_and_ndjson() -> None:
    pubs = [{"URL": "0.0.0.0", "TargetPort": 80, "PublishedPort": 5000, "Protocol": "tcp"}]
    as_array = json.dumps([{"Service": "web", "Publishers": pubs}])
    as_ndjson = "\n".join(json.dumps(o) for o in [{"Service": "web", "Publishers": pubs}])
    assert _publishers(as_array) == pubs
    assert _publishers(as_ndjson) == pubs
    assert _publishers("") == []


def test_pick_published_matches_target_then_falls_back() -> None:
    pubs = [
        {"URL": "0.0.0.0", "TargetPort": 80, "PublishedPort": 50080},
        {"URL": "::", "TargetPort": 80, "PublishedPort": 50080},
    ]
    assert _pick_published(pubs, 80) == 50080
    # No match on the requested container port, but a single published port -> use it.
    assert _pick_published([{"TargetPort": 3306, "PublishedPort": 49999}], 80) == 49999
    # Ambiguous (two different published ports, none matching) -> give up rather than guess.
    ambiguous = [{"TargetPort": 1, "PublishedPort": 11}, {"TargetPort": 2, "PublishedPort": 22}]
    assert _pick_published(ambiguous, 80) is None


def test_project_name_is_docker_safe() -> None:
    name = _project_name("web1", "httpd/CVE-2021-41773")
    assert name == "castle-web1-httpd-cve-2021-41773"
    assert all(c.isalnum() or c in "-_" for c in name)


def run() -> None:
    import tempfile

    for fn in (
        test_up_brings_services_up_and_writes_port_map,
        test_up_uses_project_per_module_and_dynamic_port_override,
        test_no_vulhub_artifacts_is_a_clean_no_op,
        test_compose_up_failure_is_reported,
        test_missing_published_port_is_reported,
        test_port_that_never_answers_fails,
        test_down_tears_down_each_project,
    ):
        with tempfile.TemporaryDirectory() as d:
            fn(Path(d))
    test_publishers_parses_array_and_ndjson()
    test_pick_published_matches_target_then_falls_back()
    test_project_name_is_docker_safe()
    print("OK: local backend builds a project-per-module compose up with a dynamic-port override, "
          "discovers the published port, writes 127.0.0.1 + port_map back into the manifest, "
          "reports failures, and tears each project down.")


if __name__ == "__main__":
    run()
