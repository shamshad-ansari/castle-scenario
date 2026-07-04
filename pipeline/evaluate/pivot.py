"""Pivot routing — reach internal hosts through a foothold, the way an attacker would.

An internet-facing host is scanned and exploited directly on its floating IP. An internal host
has no floating IP: it lives on a segment the evaluator cannot route to, exactly as a real
attacker cannot touch it until they own a machine that can. The foothold host named by the
internal host's manifest ``pivot`` entry is that machine.

The live [`SSHPivotRouter`][pipeline.evaluate.pivot.SSHPivotRouter] opens an SSH local
port-forward through the foothold so the probe and exploit runner transparently target
``127.0.0.1:<local>`` while the foothold carries the traffic to ``<internal_ip>:<port>``. The
tooling (nmap, the module's exploit command) stays on the evaluator machine — nothing needs to
be installed on the foothold. A forward is opened lazily, once per ``(host, port)`` the agent
actually reaches, and every forward is torn down on ``close``.

The router is an injectable seam like the probe and runner: the agent takes a
[`PivotRouter`][pipeline.evaluate.pivot.PivotRouter] and unit tests pass a fake, so the agent's
pivot handling is exercised offline without SSH.
"""

from __future__ import annotations

import abc
import socket
import subprocess
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

__all__ = ["Endpoint", "PivotError", "PivotRouter", "SSHPivotRouter", "PivotHost"]


@dataclass(frozen=True)
class Endpoint:
    """The address/port the evaluator should actually connect to for a logical ``(host, port)``.

    For a directly reachable host this is the host's own address and the declared port; for a
    pivoted host it is a loopback endpoint backed by an SSH forward through the foothold.
    """

    address: str
    port: int


class PivotError(Exception):
    """The foothold transport to a pivoted host could not be established.

    Raised when the SSH jump to the foothold fails (host down, auth rejected, forward refused).
    Distinct from a reachable foothold whose target service port is simply closed — that surfaces
    as a normal closed-port finding once the forward is up.
    """


class PivotRouter(abc.ABC):
    """Resolves how the evaluator reaches each ``(host, port)``: directly, or via a foothold.

    Lifecycle: ``open`` prepares the router, ``close`` tears down any transport it established;
    both are also driven by the context-manager protocol. ``endpoint`` may open a transport on
    first use and raises [`PivotError`][pipeline.evaluate.pivot.PivotError] if the foothold is
    unreachable.
    """

    @abc.abstractmethod
    def is_pivoted(self, host: str) -> bool:
        """Whether ``host`` is reached through a foothold rather than directly."""

    @abc.abstractmethod
    def endpoint(self, host: str, port: int) -> Endpoint:
        """The concrete endpoint to reach ``host:port`` — a local forward for a pivoted host."""

    def open(self) -> None:  # pragma: no cover - default no-op
        """Prepare the router (no-op unless an implementation needs setup)."""

    def close(self) -> None:  # pragma: no cover - default no-op
        """Release any transports the router established."""

    def __enter__(self) -> "PivotRouter":
        self.open()
        return self

    def __exit__(self, *exc) -> bool:
        self.close()
        return False


@dataclass
class PivotHost:
    """Manifest-derived routing facts for one internal host reached through a foothold."""

    internal_ip: str
    foothold_address: str


class SSHPivotRouter(PivotRouter):
    """Live router: reaches internal hosts through SSH local port-forwards on the foothold.

    Build one with [`from_manifest`][pipeline.evaluate.pivot.SSHPivotRouter.from_manifest], which
    reads each host's ``pivot`` / ``internal_ip`` and the foothold's ``floating_ip`` out of the
    deployment manifest. For a pivoted ``(host, port)`` the router runs

        ssh -N -L 127.0.0.1:<local>:<internal_ip>:<port> <user>@<foothold>

    in the background, waits for the loopback port to accept, and returns that loopback endpoint.
    ``subprocess``/``socket`` seams are injectable so the mechanics can be driven in tests without
    a real SSH daemon.
    """

    def __init__(
        self,
        pivots: Dict[str, PivotHost],
        *,
        user: str,
        key_path: Optional[str] = None,
        ssh_port: int = 22,
        connect_timeout: float = 10.0,
        ready_timeout: float = 15.0,
        popen: Callable[..., subprocess.Popen] = subprocess.Popen,
        probe: Callable[[str, int, float], bool] = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._pivots = dict(pivots)
        self._user = user
        self._key_path = key_path
        self._ssh_port = ssh_port
        self._connect_timeout = connect_timeout
        self._ready_timeout = ready_timeout
        self._popen = popen
        self._probe = probe or _tcp_accepts
        self._sleep = sleep
        self._clock = clock
        # Cache one forward per (host, port); each carries the Popen handle and the local port.
        self._forwards: Dict[Tuple[str, int], _Forward] = {}

    # -- construction ------------------------------------------------------ #
    @classmethod
    def from_manifest(
        cls,
        manifest: dict,
        *,
        user: str,
        key_path: Optional[str] = None,
        ssh_port: int = 22,
        **kwargs,
    ) -> Optional["SSHPivotRouter"]:
        """Build a router from a deployment manifest, or ``None`` if no host declares a pivot.

        A host is pivoted when its manifest entry carries a ``pivot`` naming a foothold that has a
        resolved ``floating_ip``, and the host itself has a resolved ``internal_ip``. Hosts missing
        either fact are skipped (the agent then addresses them directly and reports the gap), so a
        partially resolved manifest degrades rather than crashing.
        """
        hosts = manifest.get("hosts", {}) if isinstance(manifest, dict) else {}
        pivots: Dict[str, PivotHost] = {}
        for name, entry in hosts.items():
            if not isinstance(entry, dict):
                continue
            foothold = entry.get("pivot")
            internal_ip = entry.get("internal_ip")
            if not foothold or not internal_ip:
                continue
            foothold_entry = hosts.get(foothold)
            foothold_addr = (
                foothold_entry.get("floating_ip") if isinstance(foothold_entry, dict) else None
            )
            if not foothold_addr:
                continue
            pivots[name] = PivotHost(internal_ip=str(internal_ip), foothold_address=str(foothold_addr))
        if not pivots:
            return None
        return cls(pivots, user=user, key_path=key_path, ssh_port=ssh_port, **kwargs)

    # -- router API -------------------------------------------------------- #
    def is_pivoted(self, host: str) -> bool:
        return host in self._pivots

    def endpoint(self, host: str, port: int) -> Endpoint:
        if host not in self._pivots:
            raise PivotError(f"host '{host}' is not a pivoted host")
        cached = self._forwards.get((host, port))
        if cached is not None:
            return Endpoint("127.0.0.1", cached.local_port)
        forward = self._open_forward(host, port)
        self._forwards[(host, port)] = forward
        return Endpoint("127.0.0.1", forward.local_port)

    def close(self) -> None:
        for forward in self._forwards.values():
            forward.terminate()
        self._forwards.clear()

    # -- internals --------------------------------------------------------- #
    def _open_forward(self, host: str, port: int) -> "_Forward":
        pivot = self._pivots[host]
        local_port = _free_local_port()
        command = self._ssh_command(local_port, pivot, port)
        proc = self._popen(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
        )
        if not self._wait_ready(proc, local_port):
            _terminate(proc)
            raise PivotError(
                f"could not establish the SSH pivot to foothold '{pivot.foothold_address}' for "
                f"internal host '{host}' ({pivot.internal_ip}:{port}); the foothold may be down, "
                "the SSH key/user wrong, or the forward refused."
            )
        return _Forward(proc=proc, local_port=local_port)

    def _ssh_command(self, local_port: int, pivot: PivotHost, remote_port: int) -> List[str]:
        command = [
            "ssh",
            "-N",
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ExitOnForwardFailure=yes",
            "-o", f"ConnectTimeout={int(self._connect_timeout)}",
            "-p", str(self._ssh_port),
            "-L", f"127.0.0.1:{local_port}:{pivot.internal_ip}:{remote_port}",
        ]
        if self._key_path:
            command += ["-i", self._key_path, "-o", "IdentitiesOnly=yes"]
        command.append(f"{self._user}@{pivot.foothold_address}")
        return command

    def _wait_ready(self, proc: subprocess.Popen, local_port: int) -> bool:
        """Poll until the loopback forward accepts, or the ssh process dies / we time out."""
        deadline = self._clock() + self._ready_timeout
        while self._clock() < deadline:
            if proc.poll() is not None:  # ssh exited (auth/forward failure) before binding.
                return False
            if self._probe("127.0.0.1", local_port, 1.0):
                return True
            self._sleep(0.25)
        return False


@dataclass
class _Forward:
    """A live SSH port-forward: the background process and the loopback port it bound."""

    proc: subprocess.Popen
    local_port: int

    def terminate(self) -> None:
        _terminate(self.proc)


def _terminate(proc: subprocess.Popen) -> None:
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:  # pragma: no cover - best-effort teardown
        try:
            proc.kill()
        except Exception:
            pass


def _free_local_port() -> int:
    """Ask the OS for a free loopback port to hand to the SSH forward."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _tcp_accepts(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False
