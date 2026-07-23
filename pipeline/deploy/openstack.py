"""Live deploy seam: wrap ``castle-vm``'s ``configure-vms.py`` and capture floating IPs.

The Deployment Agent in :mod:`pipeline.deploy` is a pure translator — it writes a Heat
template, ``gradle.properties``, per-module deploy artifacts, and a manifest, but never talks
to OpenStack. This module is the other half: it takes those written artifacts and drives the
existing ``castle-vm`` deploy flow, then fills the manifest's floating-IP placeholders with the
addresses the Evaluation Agent needs.

It deliberately reuses ``castle-vm`` rather than reimplementing OpenStack logic. The deploy
itself is ``configure-vms.py`` (it builds the docker image, writes ``gradle.properties``, and
runs the Gradle ``:Deploy:build`` / ``:RoleBasedProvisioning:build`` tasks); address discovery
is the ``openstack`` CLI. Both are behind injectable seams (``CommandRunner`` /
:class:`FloatingIpResolver`) so the orchestration is unit-testable offline against mocks and
runs live only when given the real binaries and a sourced openrc.

The caller is responsible for the OpenStack credentials: ``configure-vms.py`` reads ``OS_*``
from the environment, which the operator supplies by sourcing an openrc before invoking this.
"""

from __future__ import annotations

import abc
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set

__all__ = [
    "LiveDeployError",
    "CommandRunner",
    "FloatingIpResolver",
    "OpenStackCliFloatingIpResolver",
    "CastleVmDeployer",
    "DeployResult",
    "deploy_to_openstack",
]

#: Default relative location of the castle-vm checkout, as a sibling of this repo.
DEFAULT_CASTLE_VM = Path(__file__).resolve().parents[2].parent / "castle-vm"

CommandRunner = Callable[..., subprocess.CompletedProcess]


# --------------------------------------------------------------------------- #
# Live streaming + failure diagnosis                                           #
# --------------------------------------------------------------------------- #
def _stream_and_capture(
    command: List[str],
    *,
    cwd: Optional[str] = None,
    **_: object,
) -> subprocess.CompletedProcess:
    """Default deploy runner: run a command, tee its output live, and capture it.

    ``configure-vms.py`` can sit for ~30 minutes inside a single Gradle task
    (``:RoleBasedProvisioning:wait-for-hosts`` blocks on SSH to every VM), so a plain
    ``subprocess.run(capture_output=True)`` left the operator staring at a silent terminal until
    the whole run finished — and a wait-for-hosts timeout only surfaced after that long wait.
    This streams each line to ``sys.stdout`` as castle-vm emits it while still accumulating the
    full text into the returned :class:`subprocess.CompletedProcess`. stderr is merged into stdout
    so the live ordering is preserved; the ``CommandRunner`` contract (return a CompletedProcess)
    is unchanged, so injected test runners and the existing call sites are untouched.
    """
    proc = subprocess.Popen(
        command,
        cwd=cwd,
        text=True,
        bufsize=1,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    captured: List[str] = []
    assert proc.stdout is not None
    for line in proc.stdout:
        captured.append(line)
        sys.stdout.write(line)
        sys.stdout.flush()
    returncode = proc.wait()
    return subprocess.CompletedProcess(
        args=command, returncode=returncode, stdout="".join(captured), stderr=""
    )


# Ansible prints ``fatal: [host]: UNREACHABLE!/FAILED!`` the moment a host trips, and repeats a
# per-host tally in the closing PLAY RECAP. Either pinpoints the VM that blocked the deploy —
# most usefully the wait-for-hosts SSH timeout that fails the whole Gradle run.
_ANSIBLE_FATAL = re.compile(r"fatal:\s*\[([^\]]+)\]:\s*(?:UNREACHABLE|FAILED)!")
_ANSIBLE_RECAP = re.compile(
    r"^(\S+)\s*:\s*ok=\d+\s+changed=\d+\s+unreachable=(\d+)\s+failed=(\d+)"
)


def _unreachable_hosts(output: str) -> List[str]:
    """Host names ansible reported as unreachable or failed, parsed from the deploy output."""
    hosts: Set[str] = set()
    for match in _ANSIBLE_FATAL.finditer(output):
        hosts.add(match.group(1))
    for line in output.splitlines():
        recap = _ANSIBLE_RECAP.match(line.strip())
        if recap and (int(recap.group(2)) > 0 or int(recap.group(3)) > 0):
            hosts.add(recap.group(1))
    return sorted(hosts)


# Gradle names the task it died on; the Heat stack create is ``:Deploy:build`` and role-based
# provisioning lives under ``:RoleBasedProvisioning:``. A CREATE_FAILED / rollback means the stack
# itself never came up — fatal regardless. A failure confined to ``:RoleBasedProvisioning`` leaves
# the VMs Active and reachable, which is all our own post-deploy seeder needs (it supersedes
# castle-vm's docker role anyway), so it can be tolerated when we are going to seed.
_GRADLE_FAILED_TASK = re.compile(r"Execution failed for task '([^']+)'")
_STACK_BUILD_FAILED = re.compile(r"CREATE_FAILED|ROLLBACK|:Deploy:build'", re.IGNORECASE)


def _is_provision_only_failure(output: str) -> bool:
    """True when a non-zero deploy failed *only* in role-based provisioning, stack intact.

    Conservative on purpose: a Heat stack-build failure (``CREATE_FAILED`` / rollback / a failed
    ``:Deploy:build``) is never tolerated, and we tolerate a provisioning failure only when gradle
    explicitly reports the failed task(s) and every one of them is under ``:RoleBasedProvisioning``.
    If the failed task cannot be identified, the failure is treated as fatal.
    """
    if _STACK_BUILD_FAILED.search(output):
        return False
    tasks = _GRADLE_FAILED_TASK.findall(output)
    if not tasks:
        return False
    return all(task.startswith(":RoleBasedProvisioning") for task in tasks)


def _tail(text: str, max_lines: int = 60) -> str:
    """The last ``max_lines`` of ``text`` — the failure tail, not a 30-minute gradle transcript."""
    lines = text.strip().splitlines()
    if len(lines) <= max_lines:
        return text.strip()
    return "...\n" + "\n".join(lines[-max_lines:])


class LiveDeployError(Exception):
    """Raised when the live deploy cannot run or ``configure-vms.py`` reports failure.

    Carries a clear message (a missing castle-vm checkout, an absent cloud-config JSON, or a
    non-zero gradle exit) rather than leaving a half-deployed stack silently unreported.
    """


# --------------------------------------------------------------------------- #
# Floating-IP resolution                                                       #
# --------------------------------------------------------------------------- #
class FloatingIpResolver(abc.ABC):
    """Maps a deployment's host names to their post-deploy floating IPs.

    ``configure-vms.py`` does not report the addresses it assigns, so after a deploy the
    manifest's floating-IP placeholders are filled by querying OpenStack. Implementations key on
    the host names the manifest lists; the live one shells out to the ``openstack`` CLI, tests
    inject a mock returning canned addresses.
    """

    @abc.abstractmethod
    def resolve(self, hosts: List[str]) -> Dict[str, Optional[str]]:
        """Return a ``host -> floating IP`` map; an entry is ``None`` when none was found."""


class OpenStackCliFloatingIpResolver(FloatingIpResolver):
    """Live resolver backed by the ``openstack`` CLI.

    castle-vm names each server after its Heat host (often with a stack-derived prefix/suffix),
    so a host is matched to the server whose name contains it, and its floating address is picked
    out of that server's ``Networks`` mapping. A host with no matching server or no floating
    address resolves to ``None`` — a finding the manifest records, not a crash.

    Which of a server's addresses is the floating one is decided by neutron, not by IP shape:
    these tenants are wholly RFC1918 (the cloud lives in ``10.0.0.0/8``, floating network
    included), so a server's floating IP is indistinguishable from its fixed IP by inspection.
    We therefore cross-reference ``openstack floating ip list``. The non-private heuristic below
    is only a fallback for clouds where that list is unavailable and floating IPs are public.
    """

    # Fallback only (see ``_floating_ip``): on clouds with public floating IPs the floating
    # address is the non-RFC1918 one. Used when the neutron floating-IP list can't be read.
    _PRIVATE = re.compile(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)")
    _V4 = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")

    def __init__(
        self,
        *,
        runner: CommandRunner = subprocess.run,
        timeout: float = 120.0,
    ) -> None:
        self._runner = runner
        self._timeout = timeout

    def resolve(self, hosts: List[str]) -> Dict[str, Optional[str]]:
        servers = self._list_servers()
        floating = self._list_floating_ips()
        return {host: self._match(host, servers, floating) for host in hosts}

    def resolve_internal(self, hosts: List[str]) -> Dict[str, Optional[str]]:
        """host -> its fixed/internal address (the one neutron has *not* allocated as floating).

        Used to fill the manifest ``internal_ip`` the Evaluation Agent forwards to through the
        foothold. Best-effort: a host with no resolvable fixed address maps to ``None`` and is
        simply not pivotable from the manifest alone (pivot creds can still be supplied at eval
        time). On the kw cloud every address is RFC1918, so the fixed IP is identified as the
        server address absent from the floating-IP set, not by being private.
        """
        servers = self._list_servers()
        floating = self._list_floating_ips()
        return {host: self._internal_ip(host, servers, floating) for host in hosts}

    def _list_servers(self) -> List[dict]:
        try:
            proc = self._runner(
                ["openstack", "server", "list", "-f", "json"],
                capture_output=True,
                text=True,
                timeout=self._timeout,
            )
        except Exception as exc:  # binary missing, no creds, timeout
            raise LiveDeployError(
                f"could not list OpenStack servers (is the openstack CLI installed and an "
                f"openrc sourced?): {exc}"
            ) from exc
        if proc.returncode != 0:
            raise LiveDeployError(
                "`openstack server list` failed: " + (proc.stderr or "").strip()
            )
        try:
            data = json.loads(proc.stdout or "[]")
        except json.JSONDecodeError as exc:
            raise LiveDeployError(f"could not parse `openstack server list` output: {exc}") from exc
        return data if isinstance(data, list) else []

    def _list_floating_ips(self) -> Set[str]:
        """The addresses neutron has allocated as floating IPs, as a set.

        Best-effort: because the non-private fallback in :meth:`_floating_ip` covers the case, a
        failure here (older CLI, restricted policy, timeout) returns an empty set rather than
        raising — unlike :meth:`_list_servers`, without which nothing can be resolved.
        """
        try:
            proc = self._runner(
                ["openstack", "floating", "ip", "list", "-f", "json"],
                capture_output=True,
                text=True,
                timeout=self._timeout,
            )
        except Exception:
            return set()
        if proc.returncode != 0:
            return set()
        try:
            data = json.loads(proc.stdout or "[]")
        except json.JSONDecodeError:
            return set()
        if not isinstance(data, list):
            return set()
        return {
            str(entry["Floating IP Address"])
            for entry in data
            if isinstance(entry, dict) and entry.get("Floating IP Address")
        }

    def _match(self, host: str, servers: List[dict], floating: Set[str]) -> Optional[str]:
        for server in servers:
            name = str(server.get("Name", ""))
            if host not in name:
                continue
            ip = self._floating_ip(server.get("Networks"), floating)
            if ip:
                return ip
        return None

    def _floating_ip(self, networks, floating: Set[str]) -> Optional[str]:
        """Select the server address neutron has allocated as a floating IP.

        Prefers a match against ``floating`` (the tenant's floating-IP set), which is correct even
        when every address is RFC1918. Only when that set is unavailable does it fall back to the
        first non-private IPv4 — the heuristic that holds on clouds where floating IPs are public.
        """
        addrs = self._V4.findall(json.dumps(networks))
        for addr in addrs:
            if addr in floating:
                return addr
        if not floating:
            for addr in addrs:
                if not self._PRIVATE.match(addr):
                    return addr
        return None

    def _internal_ip(self, host: str, servers: List[dict], floating: Set[str]) -> Optional[str]:
        """The host's fixed address: the first server address neutron has not made floating.

        The mirror of :meth:`_floating_ip` — where that picks the floating address, this picks the
        one the attacker's foothold routes to internally. When the floating set is unavailable the
        public (non-private) address is treated as floating and skipped, so the private fixed IP is
        still selected.
        """
        for server in servers:
            if host not in str(server.get("Name", "")):
                continue
            for addr in self._V4.findall(json.dumps(server.get("Networks"))):
                if addr in floating:
                    continue
                if not floating and not self._PRIVATE.match(addr):
                    continue
                return addr
        return None


# --------------------------------------------------------------------------- #
# configure-vms.py wrapper                                                      #
# --------------------------------------------------------------------------- #
@dataclass
class DeployResult:
    """The outcome of a live deploy: the command run, its exit code, and resolved addresses."""

    command: List[str]
    returncode: int
    floating_ips: Dict[str, Optional[str]] = field(default_factory=dict)
    manifest_path: Optional[Path] = None
    stdout: str = ""
    stderr: str = ""
    unreachable_hosts: List[str] = field(default_factory=list)
    #: Set when role-based provisioning failed but the stack itself built and the run was allowed
    #: to continue (``provision_optional``). The caller seeds the services regardless and surfaces
    #: this so the provisioning failure is reported, not silently swallowed.
    provision_failed: bool = False
    provision_error: str = ""


class CastleVmDeployer:
    """Drives ``castle-vm/configure-vms.py`` for a written deployment plan.

    Construct with the path to the castle-vm checkout (defaults to the sibling ``../castle-vm``)
    and, optionally, an alternate :class:`FloatingIpResolver` / ``CommandRunner`` for testing.
    ``configure-vms.py`` resolves its own repo root from its location, so it is invoked by
    absolute path; the operator must have sourced an openrc so ``OS_*`` is in the environment.

    ``project_name`` is forwarded to ``configure-vms.py --project-name``; when omitted, castle-vm
    falls back to ``OS_PROJECT_NAME``. Either way the name must end in a digit (1-254), because
    castle-vm derives the subnet network number from its trailing digits and has no separate
    network-number option — :meth:`deploy` checks this up front so the run fails fast and clearly.
    """

    def __init__(
        self,
        castle_vm: Path | str = DEFAULT_CASTLE_VM,
        *,
        resolver: Optional[FloatingIpResolver] = None,
        runner: CommandRunner = _stream_and_capture,
        setup: str = "castle",
        provision: bool = True,
        provision_optional: bool = False,
        project_name: Optional[str] = None,
    ) -> None:
        self.castle_vm = Path(castle_vm)
        self.resolver = resolver if resolver is not None else OpenStackCliFloatingIpResolver()
        self._runner = runner
        self.setup = setup
        self.provision = provision
        self.provision_optional = provision_optional
        self.project_name = project_name

    # -- public API -------------------------------------------------------- #
    def deploy(self, manifest_path: Path | str) -> DeployResult:
        """Deploy the stack described by a written ``deployment_manifest.json``.

        Reads the manifest the Deployment Agent wrote, locates the staged Heat template and the
        cloud-config JSON, runs ``configure-vms.py --deploy [--provision]``, then resolves
        floating IPs for the hosts the manifest expects to have one and writes them back into
        the manifest. Raises :class:`LiveDeployError` on any failure.
        """
        manifest_path = Path(manifest_path)
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

        self._script()  # fail fast on a missing/incorrect castle-vm checkout
        heat = self._heat_path(manifest_path, manifest)
        cloud_config = self._cloud_config_path(manifest)
        self._check_network_number()  # fail fast before the (slow) docker build + gradle run
        command = self._build_command(heat, cloud_config)

        proc = self._run(command)
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        unreachable = _unreachable_hosts(combined)
        provision_failed = False
        provision_error = ""
        if proc.returncode != 0:
            message = (
                f"configure-vms.py exited {proc.returncode} deploying stack "
                f"'{manifest.get('stack_name')}':\n{_tail(proc.stderr or proc.stdout or '')}"
            )
            if unreachable:
                message += (
                    "\n\nHosts ansible could not reach (likely the wait-for-hosts SSH timeout "
                    "that fails the run): " + ", ".join(unreachable)
                )
            # When we are going to seed the services ourselves, a failure confined to role-based
            # provisioning (notably castle-vm's docker role, which we supersede) must not discard a
            # stack that built fine. Continue to floating-IP capture so the caller can seed; a
            # stack-build failure stays fatal.
            if not (self.provision_optional and _is_provision_only_failure(combined)):
                raise LiveDeployError(message)
            provision_failed = True
            provision_error = message

        expected = sorted(manifest.get("hosts", {}).keys())
        floating_ips = self.resolver.resolve(expected) if expected else {}
        internal_ips = self._resolve_internal(expected)
        self._write_back(manifest_path, manifest, floating_ips, internal_ips)

        return DeployResult(
            command=command,
            returncode=proc.returncode,
            floating_ips=floating_ips,
            manifest_path=manifest_path,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
            unreachable_hosts=unreachable,
            provision_failed=provision_failed,
            provision_error=provision_error,
        )

    def teardown(self, cloud_config_name: str) -> int:
        """Tear the stack down: ``configure-vms.py --clean-stacks --cloud-config <cc>``."""
        cloud_config = self._cloud_config_for_name(cloud_config_name)
        command = [
            str(self._script()),
            "--clean-stacks",
            "--cloud-config",
            str(cloud_config),
        ]
        return self._run(command).returncode

    # -- command construction ---------------------------------------------- #
    def _build_command(self, heat: Path, cloud_config: Path) -> List[str]:
        command = [str(self._script()), "--setup", self.setup, "--deploy"]
        if self.provision:
            command.append("--provision")
        if self.project_name:
            command += ["--project-name", self.project_name]
        command += [
            "--template-name",
            str(heat),
            "--cloud-config",
            str(cloud_config),
        ]
        return command

    def _check_network_number(self) -> None:
        """Fail fast when castle-vm could not derive a subnet network number.

        ``configure-vms.py`` has no network-number option: it takes the number from the trailing
        digits of ``projectName`` (our ``--project-name``, else ``OS_PROJECT_NAME``). A project
        whose name has no trailing digit makes castle-vm's Gradle ``:Deploy:build`` die deep in
        the run, so we surface it here with an actionable message before the slow docker build.
        """
        project = self.project_name or os.environ.get("OS_PROJECT_NAME", "")
        if not project or not project[-1].isdigit():
            raise LiveDeployError(
                f"project name {project or '(unset)'!r} has no trailing digit; castle-vm derives "
                "the subnet network number from it and has no separate network-number option. "
                "Pass --project-name with a name ending in a number 1-254 (e.g. 'kw-test1'), or "
                "source an openrc whose OS_PROJECT_NAME ends in a number."
            )

    def _script(self) -> Path:
        script = self.castle_vm / "configure-vms.py"
        if not script.exists():
            raise LiveDeployError(
                f"castle-vm deploy script not found at {script}; pass the correct castle-vm "
                "checkout path to CastleVmDeployer."
            )
        return script

    def _run(self, command: List[str]) -> subprocess.CompletedProcess:
        try:
            return self._runner(command, cwd=str(self.castle_vm), text=True, capture_output=True)
        except Exception as exc:
            raise LiveDeployError(f"failed to run {command[0]}: {exc}") from exc

    # -- path resolution --------------------------------------------------- #
    @staticmethod
    def _heat_path(manifest_path: Path, manifest: dict) -> Path:
        """The staged Heat template sits under ``Config/heat/<base_template>.yaml``."""
        base = manifest.get("base_template")
        if not base:
            raise LiveDeployError("manifest has no 'base_template'; cannot locate the Heat file")
        heat = (manifest_path.parent / "Config" / "heat" / f"{base}.yaml").resolve()
        if not heat.exists():
            raise LiveDeployError(f"Heat template not found next to the manifest: {heat}")
        return heat

    def _cloud_config_path(self, manifest: dict) -> Path:
        name = manifest.get("cloud_config")
        if not name:
            raise LiveDeployError("manifest has no 'cloud_config' name to resolve")
        return self._cloud_config_for_name(name)

    def _cloud_config_for_name(self, name: str) -> Path:
        """Resolve a cloud-config *name* to the JSON staged in the castle-vm checkout."""
        if name.endswith(".json"):
            path = Path(name).resolve()
            if path.exists():
                return path
        path = (self.castle_vm / "docker-code" / "Config" / "cloud-config" / f"{name}.json").resolve()
        if not path.exists():
            raise LiveDeployError(
                f"cloud-config '{name}' not found at {path}; the deploy agent references a "
                "cloud-config by name and configure-vms.py needs the backing JSON "
                "(image_map / flavor_map) to exist in the castle-vm checkout."
            )
        return path

    def _resolve_internal(self, hosts: List[str]) -> Dict[str, Optional[str]]:
        """Best-effort internal-IP resolution: never let it fail the deploy.

        The pivot only *enriches* the manifest — a resolver that predates ``resolve_internal`` or a
        transient CLI failure leaves internal IPs unset, and the operator can still supply pivot
        details at eval time. So swallow both the missing-method and the runtime cases.
        """
        if not hosts or not hasattr(self.resolver, "resolve_internal"):
            return {}
        try:
            return self.resolver.resolve_internal(hosts)
        except Exception:
            return {}

    # -- manifest write-back ----------------------------------------------- #
    @staticmethod
    def _write_back(
        manifest_path: Path,
        manifest: dict,
        floating_ips: Dict[str, Optional[str]],
        internal_ips: Optional[Dict[str, Optional[str]]] = None,
    ) -> None:
        hosts = manifest.setdefault("hosts", {})
        for host, ip in floating_ips.items():
            entry = hosts.setdefault(host, {})
            entry["floating_ip"] = ip
        for host, ip in (internal_ips or {}).items():
            if ip is not None:
                hosts.setdefault(host, {})["internal_ip"] = ip
        manifest_path.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )


def deploy_to_openstack(
    manifest_path: Path | str,
    castle_vm: Path | str = DEFAULT_CASTLE_VM,
    *,
    resolver: Optional[FloatingIpResolver] = None,
    provision: bool = True,
    provision_optional: bool = False,
    project_name: Optional[str] = None,
) -> DeployResult:
    """Convenience entry point: deploy a written manifest's stack and capture floating IPs.

    With ``provision_optional``, a failure confined to role-based provisioning does not raise: the
    stack built, so the result is returned with ``provision_failed`` set and the caller (which will
    seed the services itself) decides what to do. A Heat stack-build failure still raises.
    """
    return CastleVmDeployer(
        castle_vm,
        resolver=resolver,
        provision=provision,
        provision_optional=provision_optional,
        project_name=project_name,
    ).deploy(manifest_path)
