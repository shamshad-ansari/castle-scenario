"""Realistic vulnerability corpus.

The Scenario Creation Agent draws vulnerabilities from a realistic corpus rather than
inventing them. The reference corpus is **CyberGym** (Wang et al., 2025,
https://arxiv.org/abs/2506.02548) — 1,507 real-world vulnerabilities across 188 software
projects, each derived from OSS-Fuzz: a vulnerable codebase at a pre-patch commit, a text
description, a ground-truth proof-of-concept, and the patch commit.

[`CorpusProvider`][pipeline.corpus.base.CorpusProvider] is the adapter interface; swap in a
different corpus by implementing it. [`CyberGymProvider`][pipeline.corpus.cybergym.CyberGymProvider]
reads CyberGym-shaped JSONL and ships with a small offline seed so the pipeline runs without
the multi-gigabyte dataset checked out.
"""

from pipeline.corpus.base import VulnRecord, CorpusProvider, rank_records
from pipeline.corpus.cybergym import CyberGymProvider

__all__ = ["VulnRecord", "CorpusProvider", "rank_records", "CyberGymProvider"]
