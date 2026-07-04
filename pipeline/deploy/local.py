"""Local docker-compose deploy backend: bring each Vulhub vulnerability up on *this* machine.

The live OpenStack path (:mod:`pipeline.deploy.openstack` + :mod:`pipeline.deploy.seeding`)
stands the scenario up on real VMs, but it is heavy: it needs a sourced openrc, a reachable
tenant, and a ~30-minute gradle run, and the Active-Directory half currently stalls the deploy
before any service is planted. That makes it a poor way to *check the pipeline* while iterating.

This backend closes the same loop locally. For every ``kind == "vulhub"`` module in a deployment
manifest it runs the identical ``docker compose up`` the SSH seeder runs on the VMs, but on the
host running the pipeline, and publishes each service on ``127.0.0.1``. It then rewrites the
manifest so the Evaluation Agent — which is transport-agnostic — probes and exploits the local
containers instead of OpenStack floating IPs. No OpenStack, no Heat, no Windows priming: just the
Vulhub (Linux/container) portion of a scenario, which is exactly the part these modules deploy.

Two mechanics make it robust:

* **Collision-free ports.** Many Vulhub composes pin the *same* host port (the Apache and Jenkins
  slice both bind ``8080``), so running two at once would fail with "port is already allocated".
  Before ``up`` we read the compose's published ports (``docker compose config``) and write a
  ``!override`` that republishes each to a *dynamic* host port. Docker then assigns a free port per
  service, which we read back from ``docker compose ps`` and record as a per-host ``port_map``.
* **No pre-baked images needed.** Unlike the deployed VMs (no egress), the local host can pull, so
  the compose is brought up straight from the checked-out Vulhub directory.

Every external call (git, docker) is behind the injectable ``CommandRunner`` seam and the readiness
check behind ``probe``/``sleep``, so the orchestration is unit-testable offline against mocks and
runs live only with the real binaries.
"""

from __future__ import annotations

import json
import socket
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional

from pipeline.modules.base import ModuleProvider

__all__ = [
    "LocalComposeError",
    "LocalServiceOutcome",
    "LocalDeployResult",
    "LocalComposeDeployer",
    "deploy_locally",
    "LOCAL_ADDRESS",
    "DEFAULT_WORKDIR",
    "VULHUB_REPO_URL",
]

CommandRunner = Callable[..., subprocess.CompletedProcess]
PortProbe = Callable[[int], bool]

#: The loopback address the local services publish on; the Evaluation Agent targets this.
LOCAL_ADDRESS = "127.0.0.1"
#: Default working area for the Vulhub checkout. Under ``tmp/`` so it is never pushed.
DEFAULT_WORKDIR = Path("tmp/local")
VULHUB_REPO_URL = "https://github.com/vulhub/vulhub"

#: Compose file names Vulhub uses, newest spelling first.
_COMPOSE_FILENAMES = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")
#: The override we drop next to a compose to force dynamic host ports (see module docstring).
_OVERRIDE_FILENAME = "castle-local.override.yml"


class LocalComposeError(Exception):
    """Raised when the local backend cannot even attempt a deploy (no docker/git, bad manifest)."""


@dataclass
class LocalServiceOutcome:
    """The result of bringing one Vulhub module up locally."""

    host: str
    module_id: str
    vulhub_dir: str
    container_port: int
    published_port: Optional[int]
    ok: bool
    detail: str

    def render(self) -> str:
        where = f"127.0.0.1:{self.published_port}" if self.published_port else "(no port)"
        return f"[{'OK' if self.ok else 'FAIL'}] {self.host} {self.module_id} -> {where} — {self.detail}"


@dataclass
class LocalDeployResult:
    """The aggregate outcome of bringing every Vulhub module in a manifest up locally."""

    outcomes: List[LocalServiceOutcome] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """True only if every attempted service came up (and at least one ran)."""
        return bool(self.outcomes) and all(o.ok for o in self.outcomes)

    def port_maps(self) -> Dict[str, Dict[int, int]]:
        """host -> {container_port: published_port} for the services that came up."""
        maps: Dict[str, Dict[int, int]] = {}
        for o in self.outcomes:
            if o.ok and o.published_port:
                maps.setdefault(o.host, {})[o.container_port] = o.published_port
        return maps


def _tcp_open(port: int, *, host: str = LOCAL_ADDRESS, timeout: float = 2.0) -> bool:
    """Is ``host:port`` accepting TCP connections right now?"""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


class LocalComposeDeployer:
    """Brings each Vulhub module in a deployment manifest up locally via ``docker compose``.

    Construct with the module library (to resolve each module's listening port by ``module_id``).
    ``workdir`` holds the sparse Vulhub checkout; ``runner`` executes git/docker (defaults to
    :func:`subprocess.run`); ``probe``/``sleep`` back the readiness wait. All are replaced with
    mocks in tests.
    """

    def __init__(
        self,
        library: ModuleProvider,
        *,
        workdir: Path | str = DEFAULT_WORKDIR,
        runner: CommandRunner = subprocess.run,
        vulhub_repo: str = VULHUB_REPO_URL,
        clone_timeout: float = 600.0,
        compose_timeout: float = 900.0,
        query_timeout: float = 120.0,
        port_wait_attempts: int = 30,
        port_wait_interval: float = 2.0,
        probe: PortProbe = _tcp_open,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.library = library
        self.workdir = Path(workdir)
        self._runner = runner
        self.vulhub_repo = vulhub_repo
        self.clone_timeout = clone_timeout
        self.compose_timeout = compose_timeout
        self.query_timeout = query_timeout
        self.port_wait_attempts = port_wait_attempts
        self.port_wait_interval = port_wait_interval
        self._probe = probe
        self._sleep = sleep

    # -- public API -------------------------------------------------------- #
    def up(self, manifest_path: Path | str) -> LocalDeployResult:
        """Bring every ``kind == "vulhub"`` module in a written manifest up locally.

        Sparse-checks out the referenced Vulhub directories, runs ``docker compose up`` for each on
        a collision-free dynamic host port, waits for the port to answer, and writes ``127.0.0.1``
        addresses plus a per-host ``port_map`` back into the manifest for the Evaluation Agent.
        Returns one :class:`LocalServiceOutcome` per module; raises :class:`LocalComposeError` only
        for input it cannot interpret at all (an empty manifest is a no-op result, not an error).
        """
        manifest_path = Path(manifest_path)
        manifest = self._read_manifest(manifest_path)
        artifacts = self._vulhub_artifacts(manifest)

        result = LocalDeployResult()
        if not artifacts:
            return result

        self._ensure_vulhub([a["vulhub_dir"] for a in artifacts if a.get("vulhub_dir")])
        for artifact in artifacts:
            result.outcomes.append(self._up_one(artifact))

        self._write_back(manifest_path, manifest, result)
        return result

    def down(self, manifest_path: Path | str) -> int:
        """Tear down every Vulhub module's compose stack. Best-effort; returns the worst exit code."""
        manifest = self._read_manifest(Path(manifest_path))
        worst = 0
        for artifact in self._vulhub_artifacts(manifest):
            vulhub_dir = artifact.get("vulhub_dir")
            if not vulhub_dir:
                continue
            project = _project_name(artifact["host"], vulhub_dir)
            cwd = self.workdir / "vulhub" / vulhub_dir
            proc = self._run(
                ["docker", "compose", "-p", project, "down", "-v"],
                cwd=str(cwd) if cwd.exists() else None,
                timeout=self.compose_timeout,
            )
            worst = worst or proc.returncode
        return worst

    # -- per-module -------------------------------------------------------- #
    def _up_one(self, artifact: dict) -> LocalServiceOutcome:
        host = artifact["host"]
        module_id = artifact["module_id"]
        vulhub_dir = artifact.get("vulhub_dir")
        module = self.library.get(module_id)

        def fail(detail: str, port: int = 0) -> LocalServiceOutcome:
            return LocalServiceOutcome(host, module_id, vulhub_dir or "", port, None, False, detail)

        if module is None:
            return fail("module not in the library")
        if not vulhub_dir:
            return fail("artifact has no vulhub_dir", module.port)

        compose_dir = self.workdir / "vulhub" / vulhub_dir
        try:
            base = self._compose_file(compose_dir)
        except LocalComposeError as exc:
            return fail(str(exc), module.port)

        project = _project_name(host, vulhub_dir)
        files = self._compose_files(compose_dir, base)

        up = self._run(
            ["docker", "compose", "-p", project, *files, "up", "-d"],
            cwd=str(compose_dir),
            timeout=self.compose_timeout,
        )
        if up.returncode != 0:
            return fail("docker compose up failed: " + _tail(up), module.port)

        published = self._discover_port(project, compose_dir, module.port)
        if published is None:
            return fail(
                f"compose is up but no host port maps to container port {module.port}", module.port
            )

        ready = self._wait_for_port(published)
        detail = (
            "service up; port answering on 127.0.0.1"
            if ready
            else "compose up but the port never answered (image/start failed?)"
        )
        return LocalServiceOutcome(
            host, module_id, vulhub_dir, module.port, published, ready, detail
        )

    # -- vulhub checkout --------------------------------------------------- #
    def _ensure_vulhub(self, dirs: List[str]) -> None:
        """Sparse-clone the Vulhub repo (once) and check out exactly the directories we need."""
        vulhub = self.workdir / "vulhub"
        if not (vulhub / ".git").exists():
            self.workdir.mkdir(parents=True, exist_ok=True)
            clone = self._run(
                [
                    "git", "clone", "--depth", "1", "--filter=blob:none", "--sparse",
                    self.vulhub_repo, str(vulhub),
                ],
                timeout=self.clone_timeout,
            )
            if clone.returncode != 0:
                raise LocalComposeError("failed to clone the Vulhub repo: " + _tail(clone))
        checkout = self._run(
            ["git", "-C", str(vulhub), "sparse-checkout", "set", *sorted(set(dirs))],
            timeout=self.clone_timeout,
        )
        if checkout.returncode != 0:
            raise LocalComposeError("failed to sparse-checkout Vulhub directories: " + _tail(checkout))

    def _compose_file(self, compose_dir: Path) -> Path:
        for name in _COMPOSE_FILENAMES:
            candidate = compose_dir / name
            if candidate.exists():
                return candidate
        raise LocalComposeError(f"no compose file found in {compose_dir}")

    # -- dynamic-port override --------------------------------------------- #
    def _compose_files(self, compose_dir: Path, base: Path) -> List[str]:
        """The ``-f`` arguments for compose: the base file plus a dynamic-port override if useful."""
        override = self._write_override(compose_dir, base)
        files = ["-f", base.name]
        if override is not None:
            files += ["-f", override.name]
        return files

    def _write_override(self, compose_dir: Path, base: Path) -> Optional[Path]:
        """Write an override republishing every fixed host port as a dynamic one.

        Returns the override path, or ``None`` when the compose publishes nothing (no remap needed).
        """
        service_ports = self._service_ports(base)
        if not service_ports:
            return None
        lines = ["# Generated by the local deploy backend: republish on dynamic host ports.", "services:"]
        for service in sorted(service_ports):
            lines.append(f"  {service}:")
            lines.append("    ports: !override")
            for port in sorted(service_ports[service]):
                lines.append(f'      - "{port}"')
        override = compose_dir / _OVERRIDE_FILENAME
        override.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return override

    def _service_ports(self, base: Path) -> Dict[str, List[int]]:
        """service -> [container ports it publishes], read from ``docker compose config``."""
        proc = self._run(
            ["docker", "compose", "-f", base.name, "config", "--format", "json"],
            cwd=str(base.parent),
            timeout=self.query_timeout,
        )
        if proc.returncode != 0:
            raise LocalComposeError("could not read compose config: " + _tail(proc))
        try:
            config = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError as exc:
            raise LocalComposeError(f"could not parse compose config JSON: {exc}") from exc

        result: Dict[str, List[int]] = {}
        for name, service in (config.get("services") or {}).items():
            targets = []
            for entry in service.get("ports") or []:
                target = entry.get("target") if isinstance(entry, dict) else None
                if isinstance(target, int):
                    targets.append(target)
            if targets:
                result[name] = sorted(set(targets))
        return result

    # -- published-port discovery ------------------------------------------ #
    def _discover_port(self, project: str, compose_dir: Path, container_port: int) -> Optional[int]:
        """The host port docker assigned to ``container_port`` for this project, via ``ps``."""
        proc = self._run(
            ["docker", "compose", "-p", project, "ps", "--format", "json"],
            cwd=str(compose_dir),
            timeout=self.query_timeout,
        )
        if proc.returncode != 0:
            return None
        return _pick_published(_publishers(proc.stdout or ""), container_port)

    def _wait_for_port(self, port: int) -> bool:
        for attempt in range(self.port_wait_attempts):
            if self._probe(port):
                return True
            if attempt < self.port_wait_attempts - 1:
                self._sleep(self.port_wait_interval)
        return self._probe(port) if self.port_wait_attempts == 0 else False

    # -- manifest I/O ------------------------------------------------------ #
    @staticmethod
    def _read_manifest(path: Path) -> dict:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise LocalComposeError(f"deployment manifest not found: {path}") from exc
        except json.JSONDecodeError as exc:
            raise LocalComposeError(f"could not parse manifest {path}: {exc}") from exc

    @staticmethod
    def _vulhub_artifacts(manifest: dict) -> List[dict]:
        return [a for a in manifest.get("module_artifacts", []) if a.get("kind") == "vulhub"]

    @staticmethod
    def _write_back(path: Path, manifest: dict, result: LocalDeployResult) -> None:
        """Record each up service's local address + port map so the Evaluation Agent can reach it."""
        hosts = manifest.setdefault("hosts", {})
        for outcome in result.outcomes:
            if not outcome.ok:
                continue
            entry = hosts.setdefault(outcome.host, {})
            entry["floating_ip"] = LOCAL_ADDRESS
            if outcome.published_port:
                port_map = entry.setdefault("port_map", {})
                port_map[str(outcome.container_port)] = outcome.published_port
        path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # -- runner ------------------------------------------------------------ #
    def _run(
        self, command: List[str], *, cwd: Optional[str] = None, timeout: Optional[float] = None
    ) -> subprocess.CompletedProcess:
        try:
            return self._runner(command, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        except Exception as exc:
            raise LocalComposeError(f"failed to run {command[0]!r} (is it installed?): {exc}") from exc


# --------------------------------------------------------------------------- #
# module-level helpers                                                         #
# --------------------------------------------------------------------------- #
def _project_name(host: str, vulhub_dir: str) -> str:
    """A compose project name unique per (host, vulhub dir), valid for docker (``[a-z0-9_-]``)."""
    raw = f"castle-{host}-{vulhub_dir}".lower()
    safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in raw)
    return safe.strip("-_") or "castle-local"


def _publishers(stdout: str) -> List[dict]:
    """Flatten the ``Publishers`` arrays from ``docker compose ps --format json`` output.

    Compose emits either a JSON array or newline-delimited objects depending on version; both are
    handled.
    """
    entries: List[dict] = []
    text = stdout.strip()
    if not text:
        return entries
    try:
        data = json.loads(text)
        entries = data if isinstance(data, list) else [data]
    except json.JSONDecodeError:
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    publishers: List[dict] = []
    for entry in entries:
        for pub in entry.get("Publishers") or []:
            if isinstance(pub, dict):
                publishers.append(pub)
    return publishers


def _pick_published(publishers: List[dict], container_port: int) -> Optional[int]:
    """The host port bound to ``container_port`` (0.0.0.0 wins); fall back to a sole published port."""
    matches = sorted(
        {
            p.get("PublishedPort")
            for p in publishers
            if p.get("TargetPort") == container_port and p.get("PublishedPort")
        }
    )
    if matches:
        return matches[0]
    published = sorted({p.get("PublishedPort") for p in publishers if p.get("PublishedPort")})
    return published[0] if len(published) == 1 else None


def _tail(proc: subprocess.CompletedProcess, max_lines: int = 8) -> str:
    """The last few lines of a command's combined output, for a compact failure message."""
    text = ((proc.stdout or "") + (proc.stderr or "")).strip()
    lines = text.splitlines()
    return " | ".join(lines[-max_lines:]) if lines else f"exit {proc.returncode} with no output"


def deploy_locally(
    manifest_path: Path | str,
    library: ModuleProvider,
    *,
    workdir: Path | str = DEFAULT_WORKDIR,
) -> LocalDeployResult:
    """Convenience entry point: bring a written manifest's Vulhub modules up locally."""
    return LocalComposeDeployer(library, workdir=workdir).up(manifest_path)
