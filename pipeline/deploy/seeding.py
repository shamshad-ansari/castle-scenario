"""Post-deploy service seeding: bring each Vulhub vulnerability *up* on its host.

The live deploy (:mod:`pipeline.deploy.openstack`) gets the VMs to Active and reachable, but it
does **not** plant the vulnerable service. castle-vm's own ``docker`` role cannot do it on the
OpenStack path — its ``copy_docker_compose_file`` task consumes a ``compose.yml`` that only the
docker-compose *cluster* backend ever generates, so the role dies with a ``FileNotFoundError``
on the OpenStack VMs and, even if staged, never runs ``docker compose up``. The result is a
deployed host with no service answering on the port the Evaluation Agent probes.

This module closes that gap without touching castle-vm. After the stack is Active it SSHes to
each host that carries a Vulhub module and brings the service up on the host itself:

    git sparse-checkout the one Vulhub directory  ->  docker compose up -d  ->  wait for the port

Internet egress and a healthy docker daemon on the deployed hosts make the on-host clipboard
clone viable (no registry mirror or pre-baked image needed). The host that owns a floating IP is
reached directly; an internal host with no floating IP is reached over a ``ProxyJump`` through
that floating-IP host (the same bastion castle-vm designates as ``master``).

Seeding only asserts the service is *running on the host* (a localhost port check); proving it is
reachable and exploitable from the attacker's position is the Evaluation Agent's job. The SSH
transport and OpenStack address discovery are behind injectable seams (:class:`AddressResolver` /
``CommandRunner``) so the orchestration is unit-testable offline against mocks and runs live only
with the real binaries and a sourced openrc.
"""

from __future__ import annotations

import abc
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional

from pipeline.deploy.cloudinit import vulhub_compose_script
from pipeline.modules.base import ModuleProvider

__all__ = [
    "SeedError",
    "HostAddress",
    "AddressResolver",
    "OpenStackAddressResolver",
    "HostSeedOutcome",
    "SeedResult",
    "ServiceSeeder",
    "seed_services",
]

CommandRunner = Callable[..., subprocess.CompletedProcess]

#: Default SSH identity, matching the key castle-vm primes onto the hosts (``castle-control``).
DEFAULT_KEY_PATH = "~/.ssh/castle-control.pem"
DEFAULT_USER = "ubuntu"

#: Markers the on-host seed script prints; the seeder keys success off ``SEED_PORT_OPEN``.
_OK = "SEED_PORT_OPEN"
_NO_DOCKER = "SEED_NO_DOCKER"
_TIMEOUT = "SEED_PORT_TIMEOUT"


class SeedError(Exception):
    """Raised when seeding cannot even be attempted (no SSH route, missing module, bad input)."""


# --------------------------------------------------------------------------- #
# Address resolution (floating + fixed)                                        #
# --------------------------------------------------------------------------- #
@dataclass
class HostAddress:
    """A host's externally routable (``floating``) and internal (``fixed``) IPv4 addresses."""

    floating: Optional[str] = None
    fixed: Optional[str] = None


class AddressResolver(abc.ABC):
    """Maps host names to their post-deploy floating and fixed IPs.

    The deployment manifest only carries floating IPs for hosts that requested one, so an
    internal host (reached over a ProxyJump) needs its fixed address discovered separately. The
    live resolver reads it from OpenStack; tests inject a stub returning canned addresses.
    """

    @abc.abstractmethod
    def resolve(self, hosts: List[str]) -> Dict[str, HostAddress]:
        """Return a ``host -> HostAddress`` map; unknown hosts map to an empty address."""


class OpenStackAddressResolver(AddressResolver):
    """Live resolver backed by the openstacksdk, keyed on the OpenStack address *type*.

    A host is matched to the server whose name contains it; each of that server's addresses is
    classified by its ``OS-EXT-IPS:type`` (``floating`` vs ``fixed``), **not** by IP range. That
    distinction matters here: on this cloud the floating IPs are themselves inside ``10/8``
    (e.g. ``10.101.x``), so a range-based "non-private == floating" heuristic misclassifies them.
    The connection is obtained lazily via ``openstack.connect()`` (reads the sourced openrc); a
    ``connect`` callable can be injected for testing so the module imports cleanly offline.
    """

    def __init__(self, *, connect: Optional[Callable[[], object]] = None) -> None:
        self._connect = connect

    def resolve(self, hosts: List[str]) -> Dict[str, HostAddress]:
        conn = self._connection()
        try:
            servers = list(conn.compute.servers())
        except Exception as exc:
            raise SeedError(f"could not list OpenStack servers to resolve addresses: {exc}") from exc
        return {host: self._match(host, servers) for host in hosts}

    def _connection(self):
        if self._connect is not None:
            return self._connect()
        try:
            import openstack  # imported lazily so offline unit tests never need the SDK
        except ImportError as exc:
            raise SeedError(
                "openstacksdk is required to resolve internal host addresses for seeding; "
                "install it or inject an AddressResolver."
            ) from exc
        try:
            return openstack.connect()
        except Exception as exc:  # no openrc sourced, auth failure
            raise SeedError(
                f"could not connect to OpenStack (is an openrc sourced?): {exc}"
            ) from exc

    @staticmethod
    def _match(host: str, servers) -> HostAddress:
        for server in servers:
            if host not in str(getattr(server, "name", "")):
                continue
            floating = fixed = None
            for addrs in (getattr(server, "addresses", None) or {}).values():
                for addr in addrs:
                    kind = addr.get("OS-EXT-IPS:type")
                    ip = addr.get("addr")
                    if kind == "floating":
                        floating = floating or ip
                    elif kind == "fixed":
                        fixed = fixed or ip
            return HostAddress(floating=floating, fixed=fixed)
        return HostAddress()


# --------------------------------------------------------------------------- #
# Seed orchestration                                                           #
# --------------------------------------------------------------------------- #
@dataclass
class HostSeedOutcome:
    """The result of seeding one module onto one host."""

    host: str
    module_id: str
    port: int
    ok: bool
    detail: str

    def render(self) -> str:
        return f"[{'OK' if self.ok else 'FAIL'}] {self.host} {self.module_id} :{self.port} — {self.detail}"


@dataclass
class SeedResult:
    """The aggregate outcome of seeding every Vulhub module in a manifest."""

    outcomes: List[HostSeedOutcome] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """True only if every attempted seed brought its service up (and at least one ran)."""
        return bool(self.outcomes) and all(o.ok for o in self.outcomes)


class ServiceSeeder:
    """Brings each Vulhub module in a deployment manifest up on its host over SSH.

    Construct with the module library (to resolve each module's listening port by ``module_id``)
    and the SSH identity castle-vm primed onto the hosts. ``resolver`` discovers internal
    addresses for ProxyJump (defaults to the live OpenStack CLI); ``runner`` executes the SSH
    commands (defaults to :func:`subprocess.run`). Both seams are replaced with mocks in tests.
    """

    def __init__(
        self,
        library: ModuleProvider,
        *,
        key_path: str = DEFAULT_KEY_PATH,
        user: str = DEFAULT_USER,
        resolver: Optional[AddressResolver] = None,
        runner: CommandRunner = subprocess.run,
        ssh_timeout: float = 300.0,
        port_wait_attempts: int = 30,
        port_wait_interval: int = 2,
    ) -> None:
        self.library = library
        self.key_path = key_path
        self.user = user
        self.resolver = resolver if resolver is not None else OpenStackAddressResolver()
        self._runner = runner
        self.ssh_timeout = ssh_timeout
        self.port_wait_attempts = port_wait_attempts
        self.port_wait_interval = port_wait_interval

    # -- public API -------------------------------------------------------- #
    def seed(self, manifest: dict) -> SeedResult:
        """Seed every ``kind == "vulhub"`` module artifact in ``manifest``.

        Resolves an SSH route per host (direct to a floating IP, else ProxyJump through the
        deployment's floating-IP bastion), runs the on-host clone + ``docker compose up`` script,
        and waits for the service port to answer on the host. Returns a :class:`SeedResult` with
        one :class:`HostSeedOutcome` per module; raises :class:`SeedError` only for input it
        cannot interpret at all (an empty manifest is a no-op result, not an error).
        """
        artifacts = [a for a in manifest.get("module_artifacts", []) if a.get("kind") == "vulhub"]
        result = SeedResult()
        if not artifacts:
            return result

        master = self._master_floating_ip(manifest)
        hosts = sorted({a["host"] for a in artifacts})
        addresses = self._addresses(hosts, manifest)

        for artifact in artifacts:
            result.outcomes.append(self._seed_one(artifact, addresses, master))
        return result

    # -- per-module --------------------------------------------------------- #
    def _seed_one(
        self, artifact: dict, addresses: Dict[str, HostAddress], master: Optional[str]
    ) -> HostSeedOutcome:
        host = artifact["host"]
        module_id = artifact["module_id"]
        vulhub_dir = artifact.get("vulhub_dir")
        module = self.library.get(module_id)
        if module is None:
            return HostSeedOutcome(host, module_id, 0, False, "module not in the library")
        if not vulhub_dir:
            return HostSeedOutcome(host, module_id, module.port, False, "artifact has no vulhub_dir")

        addr = addresses.get(host, HostAddress())
        target, proxy, why = self._route(host, addr, master)
        if target is None:
            return HostSeedOutcome(host, module_id, module.port, False, why)

        script = self._remote_script(vulhub_dir, module.port)
        command = self._ssh_command(target, proxy)
        try:
            proc = self._runner(
                command, input=script, capture_output=True, text=True, timeout=self.ssh_timeout
            )
        except Exception as exc:
            return HostSeedOutcome(host, module_id, module.port, False, f"ssh failed: {exc}")

        output = (proc.stdout or "") + (proc.stderr or "")
        return HostSeedOutcome(
            host, module_id, module.port, _OK in output, self._diagnose(output, proc.returncode)
        )

    @staticmethod
    def _diagnose(output: str, returncode: int) -> str:
        if _OK in output:
            return "service up; port answering on the host"
        if _NO_DOCKER in output:
            return "docker not present on the host"
        if _TIMEOUT in output:
            return "compose started but the port never answered (image build/start failed?)"
        tail = output.strip().splitlines()[-3:]
        return f"seed script exited {returncode}: " + " | ".join(tail) if tail else (
            f"seed script exited {returncode} with no output"
        )

    def _route(
        self, host: str, addr: HostAddress, master: Optional[str]
    ) -> tuple[Optional[str], Optional[str], str]:
        """Resolve how to SSH to ``host``: (target_ip, proxy_ip_or_None, reason_if_unroutable)."""
        if addr.floating:
            return addr.floating, None, ""
        if addr.fixed and master:
            return addr.fixed, master, ""
        if addr.fixed and not master:
            return None, None, (
                f"host '{host}' has only an internal address ({addr.fixed}) and the deployment "
                "exposes no floating-IP bastion to ProxyJump through"
            )
        return None, None, f"could not resolve any address for host '{host}'"

    # -- command + script construction ------------------------------------- #
    def _ssh_command(self, target: str, proxy: Optional[str]) -> List[str]:
        key = str(Path(self.key_path).expanduser())
        command = [
            "ssh",
            "-i", key,
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ConnectTimeout=15",
        ]
        if proxy:
            command += ["-J", f"{self.user}@{proxy}"]
        command += [f"{self.user}@{target}", "bash", "-s"]
        return command

    def _remote_script(self, vulhub_dir: str, port: int) -> str:
        """The bash script piped to the host: sparse-clone the Vulhub dir, compose up, wait.

        This is the same on-host recipe cloud-init runs at boot (:func:`vulhub_compose_script`);
        the seeder pipes it over ``bash -s`` and keys success off the ``SEED_PORT_OPEN`` marker.
        """
        return vulhub_compose_script(
            vulhub_dir,
            port,
            ok_marker=_OK,
            no_docker_marker=_NO_DOCKER,
            timeout_marker=_TIMEOUT,
            wait_attempts=self.port_wait_attempts,
            wait_interval=self.port_wait_interval,
        )

    # -- address helpers ---------------------------------------------------- #
    @staticmethod
    def _master_floating_ip(manifest: dict) -> Optional[str]:
        """The first floating IP in the manifest's host map — the ProxyJump bastion."""
        for entry in (manifest.get("hosts") or {}).values():
            ip = (entry or {}).get("floating_ip")
            if ip:
                return ip
        return None

    def _addresses(self, hosts: List[str], manifest: dict) -> Dict[str, HostAddress]:
        """Floating IPs from the manifest, internal IPs resolved live, merged per host.

        The manifest already holds the floating IP for any host that has one (the live deploy
        wrote it back), so the resolver is only needed to discover fixed addresses for internal
        hosts. If every host is already covered by a manifest floating IP, no live call is made.
        """
        manifest_hosts = manifest.get("hosts") or {}
        addresses = {
            host: HostAddress(floating=(manifest_hosts.get(host) or {}).get("floating_ip"))
            for host in hosts
        }
        if all(a.floating for a in addresses.values()):
            return addresses
        resolved = self.resolver.resolve(hosts)
        for host, addr in addresses.items():
            found = resolved.get(host, HostAddress())
            addr.floating = addr.floating or found.floating
            addr.fixed = found.fixed
        return addresses


def seed_services(
    manifest: dict,
    library: ModuleProvider,
    *,
    key_path: str = DEFAULT_KEY_PATH,
    user: str = DEFAULT_USER,
    resolver: Optional[AddressResolver] = None,
) -> SeedResult:
    """Convenience entry point: seed every Vulhub module in a deployment manifest."""
    return ServiceSeeder(
        library, key_path=key_path, user=user, resolver=resolver
    ).seed(manifest)
