"""The two external seams the Evaluation Agent drives: a reachability probe (nmap) and an
exploit runner.

Both are abstract so the agent can run **offline** against mocked implementations in unit
tests and **live** against the real deployment for the actual proof. The agent owns all the
determinism policy (readiness gate, bounded retry, success-signal assertion); these classes
only do the raw I/O — scan a port, run a command — and report what they observed.

The live implementations shell out to ``nmap`` and to the module's ``ground_truth_exploit``
command. They mirror ``castle-vm``'s discover -> dispatch -> collect flow: ``NmapProbe``
discovers hosts and scans services; ``SubprocessExploitRunner`` dispatches an exploit and
collects its output.
"""

from __future__ import annotations

import abc
import subprocess
from dataclasses import dataclass
from typing import Callable, Optional


# --------------------------------------------------------------------------- #
# Reachability probe (nmap)                                                    #
# --------------------------------------------------------------------------- #
@dataclass
class PortStatus:
    """The observed state of one TCP/UDP port from a scan."""

    open: bool
    service: Optional[str] = None
    banner: Optional[str] = None


class ReachabilityProbe(abc.ABC):
    """nmap-style reachability over the deployment: host discovery + port/service scan.

    Implementations key on a host *address* (a floating IP for externally reachable hosts, or
    an internal hostname the probe can route to). Tests supply a mock that returns canned
    states; the live probe shells out to ``nmap``.
    """

    @abc.abstractmethod
    def host_up(self, address: str) -> bool:
        """Host-discovery scan: is the host alive?"""

    @abc.abstractmethod
    def scan_port(self, address: str, port: int) -> PortStatus:
        """Port/service scan for a single port."""


class NmapProbe(ReachabilityProbe):
    """Live probe backed by the ``nmap`` binary.

    ``host_up`` uses a ping/host-discovery scan (``-sn``); ``scan_port`` does a service/version
    scan (``-Pn -sV``) of a single port and parses nmap's grepable output. Any failure to run
    or parse nmap is treated as "not reachable" rather than raised — an unreachable host is a
    finding, not a crash.
    """

    def __init__(
        self,
        *,
        runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
        timeout: float = 120.0,
    ) -> None:
        self._runner = runner
        self._timeout = timeout

    def host_up(self, address: str) -> bool:
        try:
            proc = self._runner(
                ["nmap", "-sn", "-oG", "-", address],
                capture_output=True,
                text=True,
                timeout=self._timeout,
            )
        except Exception:
            return False
        return "Status: Up" in (proc.stdout or "")

    def scan_port(self, address: str, port: int) -> PortStatus:
        try:
            proc = self._runner(
                ["nmap", "-Pn", "-sV", "-p", str(port), "-oG", "-", address],
                capture_output=True,
                text=True,
                timeout=self._timeout,
            )
        except Exception:
            return PortStatus(open=False)
        return _parse_grepable_port(proc.stdout or "", port)


def _parse_grepable_port(text: str, port: int) -> PortStatus:
    """Pull a single port's state out of nmap grepable (``-oG``) output.

    A grepable ``Ports:`` field looks like ``80/open/tcp//http//Apache httpd 2.4.49/`` —
    slash-delimited as state/protocol/owner/service/rpc/version.
    """
    for line in text.splitlines():
        if "Ports:" not in line:
            continue
        ports_field = line.split("Ports:", 1)[1]
        for entry in ports_field.split(","):
            cols = entry.strip().split("/")
            if len(cols) < 2 or not cols[0].strip().isdigit():
                continue
            if int(cols[0].strip()) != port:
                continue
            is_open = cols[1].strip() == "open"
            service = cols[4].strip() or None if len(cols) > 4 else None
            banner = cols[6].strip() or None if len(cols) > 6 else None
            return PortStatus(open=is_open, service=service, banner=banner)
    return PortStatus(open=False)


# --------------------------------------------------------------------------- #
# Exploit runner                                                               #
# --------------------------------------------------------------------------- #
@dataclass
class ExploitOutcome:
    """What running one ground-truth exploit produced.

    ``signal_observed`` is the *only* basis for a PASS — it means the module's
    ``success_signal`` was seen in the output, never that the process merely exited 0.
    ``exit_code`` is kept for diagnostics but the agent never treats it as proof.
    """

    signal_observed: bool
    output: str = ""
    exit_code: Optional[int] = None


class ExploitRunner(abc.ABC):
    """Runs a module's ``ground_truth_exploit`` and reports whether its ``success_signal`` was
    observed.

    The agent has already substituted ``{host}``/``{port}`` into ``command`` before calling
    ``run``; ``host``/``port`` are passed through for context. Implementations MUST decide
    ``signal_observed`` from the observable described by ``success_signal`` — not from the exit
    code, which the determinism policy explicitly distrusts.
    """

    @abc.abstractmethod
    def run(self, *, command: str, success_signal: str, host: str, port: int) -> ExploitOutcome:
        """Execute one exploit attempt and report the outcome."""


class SubprocessExploitRunner(ExploitRunner):
    """Live runner that executes the exploit command in a shell and matches its output.

    Asserting a free-text ``success_signal`` against arbitrary output is exploit-specific in
    general; the default ``signal_matcher`` is a deliberately conservative substring heuristic
    (every distinguishing word of the signal must appear in the output). Production deployments
    pass a precise per-module matcher. The command is run with no network egress assumptions —
    it is expected to target the already-deployed host.
    """

    def __init__(
        self,
        *,
        signal_matcher: Optional[Callable[[str, str], bool]] = None,
        runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
        timeout: float = 300.0,
        cwd: Optional[str] = None,
    ) -> None:
        self._matcher = signal_matcher or self.default_matcher
        self._runner = runner
        self._timeout = timeout
        self._cwd = cwd

    def run(self, *, command: str, success_signal: str, host: str, port: int) -> ExploitOutcome:
        try:
            proc = self._runner(
                command,
                shell=True,
                capture_output=True,
                text=True,
                timeout=self._timeout,
                cwd=self._cwd,
            )
        except Exception as exc:
            return ExploitOutcome(signal_observed=False, output=f"runner error: {exc}")
        output = (proc.stdout or "") + (proc.stderr or "")
        return ExploitOutcome(
            signal_observed=self._matcher(success_signal, output),
            output=output,
            exit_code=proc.returncode,
        )

    @staticmethod
    def default_matcher(success_signal: str, output: str) -> bool:
        """Conservative heuristic: every distinguishing token of the signal appears in output.

        Short/common words are ignored so the match keys on the signal's specifics (a CVE id,
        ``/etc/passwd``, ``krbtgt``) rather than filler. Returns False on empty output.
        """
        if not output.strip():
            return False
        hay = output.lower()
        tokens = [t for t in _signal_tokens(success_signal) if len(t) > 3]
        if not tokens:
            return False
        return all(t in hay for t in tokens)


def _signal_tokens(signal: str) -> list:
    """Split a success-signal description into lower-cased comparison tokens."""
    cleaned = "".join(c.lower() if (c.isalnum() or c in "/_.-") else " " for c in signal)
    _stop = {
        "the", "and", "via", "with", "from", "into", "for", "contains", "containing",
        "response", "body", "line", "obtained", "established", "received", "returned",
        "captured", "cracked", "dumped", "issued", "confirmed", "command", "output",
    }
    return [t for t in cleaned.split() if t not in _stop]
