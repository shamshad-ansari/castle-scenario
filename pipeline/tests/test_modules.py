"""Offline tests for the Vulnerability-Module Library.

No network / no LLM. Run with:  python -m pipeline.tests.test_modules
(or under pytest if installed).

Covers the issue-02 acceptance criteria: the seed library loads, lookups and
relevance ranking work, and the POC modules are retrievable. Also guards the
deploy-method policy (no ``image_version`` in the seed set).
"""

from __future__ import annotations

import re

from pipeline.modules import (
    VULHUB_CVE_MAP,
    VULHUB_PROJECT_MAP,
    ModuleLibraryProvider,
    ModuleRecord,
    rank_records,
    vulhub_ref,
)
from pipeline.schema.models import CAPABILITY_TOKENS

# The three modules the POC vertical slice (PLAN.md §8) is built on.
POC_MODULE_IDS = [
    "vulhub:apache:cve-2021-41773",
    "castle_role:adcs:esc1",
    "castle_role:dc:dcsync",
]

# Modules proven end-to-end today; every generated scenario is composed from these.
RUNNABLE_MODULE_IDS = [
    "vulhub:apache:cve-2021-41773",
    "vulhub:jenkins:cve-2018-1000861",
]

# The Evaluation Agent fills only these two placeholders (see _format_command); a runnable
# exploit must not depend on any other.
_ALLOWED_PLACEHOLDERS = {"host", "port"}
# Tools a runnable exploit may invoke: self-contained, present on the evaluator, no external
# listener/harness. (RBGScripts/* are excluded — they don't exist in the repo.)
_SELF_CONTAINED_TOOLS = {"curl", "wget", "python", "python3", "bash", "sh", "nc", "ncat"}


def _placeholders(command: str) -> set:
    return set(re.findall(r"\{(\w+)\}", command))


def test_runnable_gate() -> None:
    """Every module marked ``runnable`` must actually be runnable, and the gate must filter.

    This is the preflight that keeps ``runnable`` honest: a module carrying the flag is deployable
    here (vulhub) and its ``ground_truth_exploit`` is self-contained — only {host}/{port} to fill,
    a known present tool, a real success_signal. It would have caught the RBGScripts/* stubs and
    the {attacker}/{domain} placeholders that silently fail at evaluation.
    """
    lib = ModuleLibraryProvider()
    mods = lib.all()
    runnable = [m for m in mods if m.runnable]

    assert runnable, "no runnable modules — the Creation Agent would have nothing to build from"
    ids = {m.module_id for m in runnable}
    assert set(RUNNABLE_MODULE_IDS) <= ids, (
        f"expected {RUNNABLE_MODULE_IDS} to be runnable, got {sorted(ids)}"
    )

    for m in runnable:
        assert m.deploy_method.kind == "vulhub", (
            f"runnable module '{m.module_id}' deploys via '{m.deploy_method.kind}', but only "
            "vulhub is deployable end-to-end here"
        )
        extra = _placeholders(m.ground_truth_exploit) - _ALLOWED_PLACEHOLDERS
        assert not extra, (
            f"runnable module '{m.module_id}' exploit needs placeholders {sorted(extra)} that the "
            "Evaluation Agent never fills"
        )
        tool = m.ground_truth_exploit.strip().split()[0]
        assert tool in _SELF_CONTAINED_TOOLS, (
            f"runnable module '{m.module_id}' invokes '{tool}', not a self-contained tool "
            f"{sorted(_SELF_CONTAINED_TOOLS)}"
        )
        assert m.success_signal.strip(), f"runnable module '{m.module_id}' has no success_signal"

    # The gate filters: runnable_only never surfaces a non-runnable module, even on the
    # whole-library fallback for an AD query that no runnable module matches.
    gated = lib.query(terms=["active directory", "adcs", "dcsync"], limit=25, runnable_only=True)
    assert gated and all(m.runnable for m in gated), "runnable_only leaked a non-runnable module"
    assert len(lib.query(terms=[], limit=25, runnable_only=True)) == len(runnable)

    print(f"OK: runnable gate — {len(runnable)} runnable modules, all self-contained; filter holds.")


def test_vulhub_catalog() -> None:
    """The CVE→Vulhub reference is well-formed and agrees with the seed modules' deploy refs.

    The catalog is the authoring/validation reference for vulhub modules; this keeps it honest
    and guards each seed module's stored ``deploy_method.ref`` against a typo or a wrong Vulhub
    directory — the ref must be the canonical path the CVE maps to.
    """
    # Every entry is a real "project/CVE-..." shaped Vulhub path keyed by an upper-case CVE id.
    for cve, ref in VULHUB_CVE_MAP.items():
        assert cve == cve.upper() and cve.startswith("CVE-"), f"malformed CVE key '{cve}'"
        project, _, tail = ref.partition("/")
        assert project and tail.startswith("CVE-"), f"malformed vulhub path '{ref}' for {cve}"

    # The project fallback only ever points at a path the CVE map also knows.
    canonical_paths = set(VULHUB_CVE_MAP.values())
    for fragment, ref in VULHUB_PROJECT_MAP.items():
        assert ref in canonical_paths, f"project '{fragment}' → unknown vulhub path '{ref}'"

    # Resolution prefers the CVE-exact hit, then the project fallback.
    assert vulhub_ref(cve="CVE-2021-41773") == "httpd/CVE-2021-41773"
    assert vulhub_ref(cve="cve-2021-44228") == "log4j/CVE-2021-44228"  # case-insensitive
    assert vulhub_ref(project="an apache httpd box") == "httpd/CVE-2021-41773"
    assert vulhub_ref(cve="CVE-0000-0000", project="jenkins") == "jenkins/CVE-2018-1000861"
    assert vulhub_ref(cve="CVE-0000-0000", project="nothing-here") is None
    assert vulhub_ref() is None

    # Each seed vulhub module carrying a known CVE must store that CVE's canonical path.
    for m in ModuleLibraryProvider().all():
        if m.deploy_method.kind != "vulhub" or not m.cve:
            continue
        canonical = VULHUB_CVE_MAP.get(m.cve.upper())
        if canonical is not None:
            assert m.deploy_method.ref == canonical, (
                f"module '{m.module_id}' deploys '{m.deploy_method.ref}' but {m.cve} maps to "
                f"'{canonical}' in the vulhub catalog"
            )

    print(f"OK: vulhub catalog — {len(VULHUB_CVE_MAP)} CVEs, refs consistent with the seed library.")


def run() -> None:
    lib = ModuleLibraryProvider()

    # --- load --------------------------------------------------------------- #
    mods = lib.all()
    assert 6 <= len(mods) <= 8, f"seed library should hold 6-8 modules, got {len(mods)}"
    assert all(isinstance(m, ModuleRecord) for m in mods)

    # unique module ids
    ids = [m.module_id for m in mods]
    assert len(ids) == len(set(ids)), "module ids must be unique"

    # --- the POC modules are retrievable ------------------------------------ #
    for mid in POC_MODULE_IDS:
        rec = lib.get(mid)
        assert rec is not None, f"POC module '{mid}' missing from library"
        assert rec.ground_truth_exploit, f"module '{mid}' has no ground-truth exploit"
        assert rec.success_signal, f"module '{mid}' has no success signal"

    # --- deploy-method policy (PLAN.md §12.2): no image_version in the POC set #
    kinds = {m.deploy_method.kind for m in mods}
    assert kinds <= {"vulhub", "castle_role"}, f"unexpected deploy kinds in seed: {kinds}"
    assert "image_version" not in kinds, "image_version is banned in the POC seed set"

    # --- chaining metadata draws from the closed capability-token vocabulary - #
    for m in mods:
        assert m.requires in CAPABILITY_TOKENS, f"{m.module_id} requires unknown token '{m.requires}'"
        assert m.grants in CAPABILITY_TOKENS, f"{m.module_id} grants unknown token '{m.grants}'"

    # --- query() ranks by relevance ----------------------------------------- #
    # A web/http request should surface the Apache foothold module near the top.
    ranked = lib.query(terms=["web", "http", "apache", "rce"], limit=5)
    assert ranked, "query returned nothing"
    assert any(r.module_id == "vulhub:apache:cve-2021-41773" for r in ranked[:3]), (
        "expected the Apache module among the top web/http results"
    )

    # An Active-Directory request should surface the ADCS ESC1 module.
    ad_ranked = lib.query(terms=["active directory", "adcs", "certificate", "privesc"], limit=5)
    assert any(r.module_id == "castle_role:adcs:esc1" for r in ad_ranked), (
        "expected the ADCS ESC1 module for an AD/certificate request"
    )

    # rank_records is deterministic for the same input.
    a = [r.module_id for r in rank_records(mods, terms=["http", "web"], limit=3)]
    b = [r.module_id for r in rank_records(mods, terms=["http", "web"], limit=3)]
    assert a == b, "ranking must be deterministic"

    print(f"OK: module library ({len(mods)} modules), lookup, ranking, and deploy policy all pass.")

    # The runnable gate that keeps generated scenarios deployable+evaluatable.
    test_runnable_gate()

    # The CVE→Vulhub reference and its consistency with the seed library.
    test_vulhub_catalog()


if __name__ == "__main__":
    run()
