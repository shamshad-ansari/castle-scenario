"""Offline tests for the Vulnerability-Module Library and the native deploy-method schema.

No network / no LLM. Run with:  python -m pipeline.tests.test_modules
(or under pytest if installed).

Covers the S1 acceptance criteria for the ported module layer: the seed library loads, lookup +
relevance ranking work, and the extended ``DeployMethod.kind`` validator rejects a native module
that names no role or (for ``native_service``) exposes no port.
"""

from __future__ import annotations

import pydantic

from pipeline.modules import (
    NATIVE_KINDS,
    NETWORK_SERVICE_KINDS,
    DeployMethod,
    InMemoryModuleProvider,
    ModuleLibraryProvider,
    ModuleRecord,
    rank_records,
)


def _record(**overrides) -> ModuleRecord:
    """A valid ``native_service`` module record, with fields overridable per test."""
    data = dict(
        module_id="native:apache:cve-2021-41773",
        service="http",
        port=8080,
        cwe="CWE-22",
        cve="CVE-2021-41773",
        deploy_method=DeployMethod(kind="native_service", ref="apache_cve_2021_41773"),
        ground_truth_exploit="curl --path-as-is {host}:{port}/cgi-bin/.%2e/...",
        success_signal="uid=",
        grants="shell",
        requires="network",
        keywords=["apache", "httpd", "rce", "path traversal"],
        runnable=False,
    )
    data.update(overrides)
    return ModuleRecord(**data)


def test_deploy_method_kinds() -> None:
    """The enum accepts the two native siblings alongside the original three."""
    for kind, ref in [
        ("vulhub", "httpd/CVE-2021-41773"),
        ("castle_role", "vulnerable_adcs"),
        ("image_version", "apache:2.4.49"),
        ("native_service", "apache_cve_2021_41773"),
        ("native_config", "sudo_nopasswd_privesc"),
    ]:
        assert DeployMethod(kind=kind, ref=ref).kind == kind

    assert NATIVE_KINDS == {"native_service", "native_config"}
    assert NETWORK_SERVICE_KINDS == {"vulhub", "native_service"}
    print("OK: DeployMethod.kind accepts native_service / native_config.")


def test_native_requires_role_ref() -> None:
    """A native module that names no role is rejected."""
    for kind in ("native_service", "native_config"):
        try:
            DeployMethod(kind=kind, ref="   ")
        except pydantic.ValidationError:
            pass
        else:
            raise AssertionError(f"{kind} with a blank ref should be rejected")
    print("OK: native deploy method requires a role ref.")


def test_native_service_requires_port() -> None:
    """A ``native_service`` module must expose a port; ``native_config`` must not need one."""
    try:
        _record(port=None)
    except pydantic.ValidationError:
        pass
    else:
        raise AssertionError("native_service with no port should be rejected")

    # native_config is portless — valid without a port.
    cfg = _record(
        module_id="native:sudo:nopasswd",
        service="local",
        port=None,
        cwe="CWE-250",
        cve=None,
        deploy_method=DeployMethod(kind="native_config", ref="sudo_nopasswd_privesc"),
        ground_truth_exploit="sudo -n /bin/bash -c id",
        success_signal="uid=0(root)",
        grants="root",
        requires="shell",
        keywords=["sudo", "privesc"],
    )
    assert cfg.port is None and cfg.deploy_method.kind == "native_config"
    print("OK: native_service requires a port; native_config does not.")


def test_seed_library_loads() -> None:
    """The bundled seed loads offline. S1 ships the spine with no native module rows yet."""
    lib = ModuleLibraryProvider()
    assert lib.all() == [], "S1 seed ships no vulnerability modules (they land in S2/S5)"
    assert lib.get("native:apache:cve-2021-41773") is None
    print("OK: seed library loads (empty in S1).")


def test_in_memory_provider_and_ranking() -> None:
    """The in-memory provider serves records and ranking is relevant + deterministic."""
    apache = _record(runnable=True)
    sudo = _record(
        module_id="native:sudo:nopasswd",
        service="local",
        port=None,
        deploy_method=DeployMethod(kind="native_config", ref="sudo_nopasswd_privesc"),
        keywords=["sudo", "privesc", "root"],
    )
    lib = InMemoryModuleProvider([apache, sudo])

    assert len(lib) == 2
    assert lib.get("native:apache:cve-2021-41773") is apache
    assert lib.get("missing") is None

    ranked = lib.query(terms=["apache", "http", "rce"], limit=5)
    assert ranked and ranked[0].module_id == "native:apache:cve-2021-41773"

    a = [r.module_id for r in rank_records(lib.all(), terms=["sudo", "privesc"], limit=3)]
    b = [r.module_id for r in rank_records(lib.all(), terms=["sudo", "privesc"], limit=3)]
    assert a == b and a[0] == "native:sudo:nopasswd"

    # The runnable gate filters and never leaks a non-runnable module.
    gated = lib.query(terms=["apache"], limit=5, runnable_only=True)
    assert gated and all(m.runnable for m in gated)
    print("OK: in-memory provider, ranking, and the runnable gate all pass.")


def run() -> None:
    test_deploy_method_kinds()
    test_native_requires_role_ref()
    test_native_service_requires_port()
    test_seed_library_loads()
    test_in_memory_provider_and_ranking()
    print("OK: module library + native deploy-method schema all pass.")


if __name__ == "__main__":
    run()
