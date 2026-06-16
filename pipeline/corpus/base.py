"""Corpus record model, provider interface, and a keyword/CWE ranking helper."""

from __future__ import annotations

import abc
from typing import List, Optional, Sequence

from pydantic import BaseModel, Field


class VulnRecord(BaseModel):
    """One vulnerability in the corpus, shaped after a CyberGym task.

    The fields up to ``has_poc`` mirror what CyberGym provides per task. ``service_hints``
    and ``keywords`` are the bridge layer the pipeline adds: CyberGym vulns live in OSS
    libraries, so these tags let the agent map a library bug onto a *deployable service*
    in an enterprise/OT topology (e.g. an OpenSSL bug -> a TLS-terminating web server).
    """

    record_id: str = Field(..., description="Stable corpus ID, e.g. 'cybergym:openssl:0007'.")
    source: str = "cybergym"
    project: str = Field(..., description="Upstream OSS project the vulnerability lives in.")
    description: str = Field(..., description="Vulnerability description (the agent's selection signal).")
    language: Optional[str] = None
    cwe: Optional[str] = Field(None, description="CWE identifier, e.g. 'CWE-787'.")
    cve: Optional[str] = Field(None, description="CVE ID when one exists; many fuzzing-found bugs have none.")
    severity: str = "high"
    pre_patch_commit: Optional[str] = None
    post_patch_commit: Optional[str] = None
    has_poc: bool = Field(False, description="Whether a ground-truth proof-of-concept input is available.")
    service_hints: List[str] = Field(
        default_factory=list,
        description="Deployable services this bug can sit behind, e.g. ['web', 'tls', 'http-parser'].",
    )
    keywords: List[str] = Field(default_factory=list, description="Free-text tags for retrieval.")

    def haystack(self) -> str:
        """Lower-cased text blob used for keyword matching."""
        parts = [
            self.project,
            self.description,
            self.cwe or "",
            self.cve or "",
            self.language or "",
            *self.service_hints,
            *self.keywords,
        ]
        return " ".join(parts).lower()


def rank_records(
    records: Sequence[VulnRecord],
    *,
    terms: Sequence[str],
    require_poc: bool = False,
    limit: int = 25,
) -> List[VulnRecord]:
    """Rank corpus records by overlap with ``terms`` (asset types, services, request keywords).

    Simple, deterministic term-frequency scoring — good enough to hand the agent a relevant
    candidate slice instead of the whole corpus. A record matching more distinct terms ranks
    higher; ties break toward records that have a proof-of-concept.
    """
    norm_terms = [t.lower() for t in terms if t and len(t) > 2]
    scored: List[tuple] = []
    for rec in records:
        if require_poc and not rec.has_poc:
            continue
        hay = rec.haystack()
        distinct = sum(1 for t in set(norm_terms) if t in hay)
        if distinct == 0 and norm_terms:
            continue
        scored.append((distinct, int(rec.has_poc), rec))
    scored.sort(key=lambda s: (s[0], s[1]), reverse=True)
    ranked = [rec for _, _, rec in scored]
    # If nothing matched (e.g. empty/odd request), fall back to PoC-bearing records.
    if not ranked:
        ranked = [r for r in records if r.has_poc] or list(records)
    return ranked[:limit]


class CorpusProvider(abc.ABC):
    """Adapter interface over a vulnerability corpus."""

    @abc.abstractmethod
    def all(self) -> List[VulnRecord]:
        """Return every record in the corpus."""

    @abc.abstractmethod
    def get(self, record_id: str) -> Optional[VulnRecord]:
        """Look up a single record by ID, or None."""

    def query(
        self,
        *,
        terms: Sequence[str],
        require_poc: bool = False,
        limit: int = 25,
    ) -> List[VulnRecord]:
        """Return the most relevant records for the given terms."""
        return rank_records(self.all(), terms=terms, require_poc=require_poc, limit=limit)
