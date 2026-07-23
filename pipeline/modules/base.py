"""Vulnerability-module record model, provider interface, and a relevance-ranking helper.

Defines the generic interface over the Vulnerability-Module Library — the input source the
Scenario Creation Agent draws vulnerabilities from. A *module* is one vulnerability per
service/container that ``castle-vm`` can deploy **and** that ships with a documented,
scriptable ground-truth exploit. Modules are atomic and self-contained; scenario complexity
comes from composing many of them across hosts, not from any one module being complex.

Concrete providers supply records in the ``ModuleRecord`` shape; the interface itself is
independent of any particular store.
"""

from __future__ import annotations

import abc
from typing import List, Literal, Optional, Sequence

from pydantic import BaseModel, Field


class DeployMethod(BaseModel):
    """How ``castle-vm`` stands the vulnerability up.

    ``kind`` selects one of the three things ``castle-vm`` already does (priority order per
    PLAN.md §12.2: ``vulhub`` > ``castle_role`` > ``image_version``); ``ref`` is the
    method-specific locator the Deployment Agent (issue 06) resolves into a concrete artifact:

    - ``vulhub`` — a Vulhub directory, e.g. ``httpd/CVE-2021-41773`` (its ``docker-compose.yml``).
    - ``castle_role`` — an existing Ansible role/playbook, e.g. ``vulnerable_adcs``.
    - ``image_version`` — a pinned vulnerable image (banned in the POC set; the expensive path).
    """

    kind: Literal["vulhub", "castle_role", "image_version"]
    ref: str = Field(..., description="Method-specific locator (vulhub dir, role name, or image tag).")


class ModuleRecord(BaseModel):
    """One atomic vulnerability module in the library.

    Each module is a single deployable + exploitable vulnerability. ``grants`` / ``requires``
    are single capability tokens from the closed vocabulary (PLAN.md §12.4); they let the
    validator and Evaluation Agent prove that exploiting one module enables the next step in a
    chain. The contract (issue 03) owns the canonical token enum; the library reuses the same
    strings. The optional ``:<asset>`` suffix on shell/admin tokens is bound at placement time,
    so module-level tokens carry the bare capability.
    """

    module_id: str = Field(
        ..., description="Stable module ID, e.g. 'vulhub:apache:cve-2021-41773'."
    )
    service: str = Field(..., description="Service the vulnerability is exposed through, e.g. 'http'.")
    port: int = Field(..., description="Default port the service listens on.")
    cwe: Optional[str] = Field(None, description="CWE identifier, e.g. 'CWE-22'.")
    cve: Optional[str] = Field(
        None, description="CVE ID. Always a real CVE in the library; hidden from players for zero-days."
    )
    deploy_method: DeployMethod
    ground_truth_exploit: str = Field(
        ..., description="Command template that proves the vuln, e.g. 'RBGScripts/Apache2449Exploit.py --target {host}:{port}'."
    )
    success_signal: str = Field(
        ..., description="Observable that proves the exploit worked (asserted instead of exit code)."
    )
    grants: str = Field(..., description="Capability token the attacker gains (enables chaining).")
    requires: str = Field(..., description="Capability token consumed as a precondition.")
    keywords: List[str] = Field(
        default_factory=list, description="Free-text tags for retrieval (software, technique, asset hints)."
    )
    runnable: bool = Field(
        False,
        description=(
            "Proven end-to-end in the current environment: castle-vm can deploy it here and its "
            "ground_truth_exploit is self-contained (only {host}/{port} to fill, tool present, a "
            "real success_signal). Only runnable modules are offered to the Scenario Creation "
            "Agent by default, so every generated scenario can actually be deployed and evaluated. "
            "A module can be library-valid (real CVE, deployable in principle) yet not runnable "
            "here — e.g. AD/castle_role modules blocked on Windows priming, or exploits that need "
            "an external listener/params the Evaluation Agent does not fill."
        ),
    )

    def haystack(self) -> str:
        """Lower-cased text blob used for keyword matching."""
        parts = [
            self.module_id,
            self.service,
            self.cwe or "",
            self.cve or "",
            self.deploy_method.ref,
            self.grants,
            *self.keywords,
        ]
        return " ".join(parts).lower()


def rank_records(
    records: Sequence[ModuleRecord],
    *,
    terms: Sequence[str],
    limit: int = 25,
    runnable_only: bool = False,
) -> List[ModuleRecord]:
    """Rank modules by overlap with ``terms`` (asset types, services, request keywords).

    Simple, deterministic term-frequency scoring — good enough to hand the agent a relevant
    candidate slice instead of the whole library. A module matching more distinct terms ranks
    higher; ties break on ``module_id`` so the order is stable for a given input.

    With ``runnable_only`` the non-runnable modules are dropped up front, so the ranking (and its
    whole-library fallback) can only ever return modules proven deployable+exploitable here.
    """
    if runnable_only:
        records = [r for r in records if r.runnable]
    norm_terms = [t.lower() for t in terms if t and len(t) > 2]
    scored: List[tuple] = []
    for rec in records:
        hay = rec.haystack()
        distinct = sum(1 for t in set(norm_terms) if t in hay)
        if distinct == 0 and norm_terms:
            continue
        scored.append((distinct, rec))
    # Sort by score desc, then module_id asc for determinism.
    scored.sort(key=lambda s: (-s[0], s[1].module_id))
    ranked = [rec for _, rec in scored]
    # If nothing matched (e.g. empty/odd request), fall back to the whole library, stably ordered.
    if not ranked:
        ranked = sorted(records, key=lambda r: r.module_id)
    return ranked[:limit]


class ModuleProvider(abc.ABC):
    """Adapter interface over the Vulnerability-Module Library (the input source).

    Implement this to back the library with a different store; only the record shape changes
    between sources, not this interface.
    """

    @abc.abstractmethod
    def all(self) -> List[ModuleRecord]:
        """Return every module in the library."""

    @abc.abstractmethod
    def get(self, module_id: str) -> Optional[ModuleRecord]:
        """Look up a single module by ID, or None."""

    def query(
        self,
        *,
        terms: Sequence[str],
        limit: int = 25,
        runnable_only: bool = False,
    ) -> List[ModuleRecord]:
        """Return the most relevant modules for the given terms.

        ``runnable_only`` restricts the result to modules proven deployable+exploitable in the
        current environment (see [`ModuleRecord.runnable`][pipeline.modules.base.ModuleRecord]).
        """
        return rank_records(self.all(), terms=terms, limit=limit, runnable_only=runnable_only)
