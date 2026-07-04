"""Offline tests for the pivot router (Stage 3 routing to internal hosts through a foothold).

No real SSH: the ``subprocess.Popen`` and socket-probe seams are injected, so the router's
manifest interpretation, SSH-forward command, readiness/failure handling, and teardown are all
exercised deterministically. Run with ``python -m pipeline.tests.test_pivot`` (or under pytest).
"""

from __future__ import annotations

from typing import List

from pipeline.evaluate.pivot import Endpoint, PivotError, PivotHost, SSHPivotRouter


class _FakeProc:
    """A stand-in for the ssh ``Popen``: alive-or-dead, and records its teardown."""

    def __init__(self, alive: bool = True) -> None:
        self._alive = alive
        self.terminated = False

    def poll(self):
        return None if self._alive else 1

    def terminate(self) -> None:
        self.terminated = True

    def wait(self, timeout=None) -> int:
        return 0

    def kill(self) -> None:  # pragma: no cover - only on terminate failure
        self._alive = False


def _recording_popen(proc):
    calls: List[list] = []

    def popen(command, **_kwargs):
        calls.append(command)
        return proc

    return popen, calls


# --------------------------------------------------------------------------- #
# from_manifest — which hosts become pivoted                                   #
# --------------------------------------------------------------------------- #
def test_from_manifest_selects_only_fully_resolved_pivots() -> None:
    manifest = {
        "hosts": {
            "web1": {"floating_ip": "203.0.113.10", "internal_ip": "10.0.5.10"},
            "app1": {"internal_ip": "10.0.6.20", "pivot": "web1"},
            "db1": {"internal_ip": None, "pivot": "web1"},  # internal_ip unresolved -> skip
            "orphan": {"internal_ip": "10.0.9.9", "pivot": "ghost"},  # no such foothold -> skip
        }
    }
    router = SSHPivotRouter.from_manifest(manifest, user="ubuntu")
    assert router is not None
    assert router.is_pivoted("app1")
    assert not router.is_pivoted("db1")
    assert not router.is_pivoted("orphan")
    assert not router.is_pivoted("web1")  # the foothold itself is reached directly


def test_from_manifest_none_without_pivots() -> None:
    manifest = {"hosts": {"web1": {"floating_ip": "203.0.113.10"}}}
    assert SSHPivotRouter.from_manifest(manifest, user="ubuntu") is None


# --------------------------------------------------------------------------- #
# endpoint — opens one SSH forward, caches it, tears it down                    #
# --------------------------------------------------------------------------- #
def test_endpoint_opens_forward_and_caches() -> None:
    proc = _FakeProc(alive=True)
    popen, calls = _recording_popen(proc)
    router = SSHPivotRouter(
        {"app1": PivotHost(internal_ip="10.0.6.20", foothold_address="203.0.113.10")},
        user="ubuntu",
        key_path="/tmp/id_rsa",
        popen=popen,
        probe=lambda host, port, timeout: True,  # forward is ready immediately
        sleep=lambda _s: None,
    )

    ep = router.endpoint("app1", 8080)
    assert ep.address == "127.0.0.1"
    assert isinstance(ep.port, int) and ep.port > 0

    command = calls[0]
    assert command[0] == "ssh" and "-N" in command
    # The forward binds a loopback port to the internal host:port, carried by the foothold.
    assert any(c.endswith(":10.0.6.20:8080") and c.startswith(f"127.0.0.1:{ep.port}:") for c in command)
    assert "ubuntu@203.0.113.10" in command
    assert "-i" in command and "/tmp/id_rsa" in command

    # A second reach of the same (host, port) reuses the forward — no new ssh process.
    again = router.endpoint("app1", 8080)
    assert again.port == ep.port
    assert len(calls) == 1

    router.close()
    assert proc.terminated


def test_endpoint_raises_when_foothold_unreachable() -> None:
    dead = _FakeProc(alive=False)  # ssh exits immediately (auth/forward failure)
    popen, _calls = _recording_popen(dead)
    router = SSHPivotRouter(
        {"app1": PivotHost(internal_ip="10.0.6.20", foothold_address="203.0.113.10")},
        user="ubuntu",
        popen=popen,
        probe=lambda host, port, timeout: False,
        sleep=lambda _s: None,
        ready_timeout=0.05,
    )
    try:
        router.endpoint("app1", 8080)
    except PivotError as exc:
        assert "foothold" in str(exc).lower() or "pivot" in str(exc).lower()
    else:  # pragma: no cover - the failure path must raise
        raise AssertionError("expected PivotError when the foothold transport cannot be established")
    # The dead process is still cleaned up.
    assert dead.terminated


def test_endpoint_rejects_non_pivoted_host() -> None:
    router = SSHPivotRouter(
        {"app1": PivotHost(internal_ip="10.0.6.20", foothold_address="203.0.113.10")},
        user="ubuntu",
        popen=_recording_popen(_FakeProc())[0],
    )
    try:
        router.endpoint("web1", 80)
    except PivotError:
        pass
    else:  # pragma: no cover
        raise AssertionError("expected PivotError for a host the router does not pivot")


def run() -> None:
    test_from_manifest_selects_only_fully_resolved_pivots()
    test_from_manifest_none_without_pivots()
    test_endpoint_opens_forward_and_caches()
    test_endpoint_raises_when_foothold_unreachable()
    test_endpoint_rejects_non_pivoted_host()
    print(
        "OK: pivot router selects fully resolved pivots from the manifest, opens/caches/tears down "
        "SSH forwards through the foothold, and fails cleanly when the foothold is unreachable."
    )


if __name__ == "__main__":
    run()
