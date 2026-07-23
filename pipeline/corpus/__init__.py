"""Validated-Scenario Corpus — the pipeline's output store.

Holds scenarios that the Evaluation Agent has proven work in emulation: their attack path was
deployed and the ground-truth exploits ran to their success signals. Only validated scenarios
are written here, each bundled with its deployment assets, validation report, and
reproducibility artifacts.

The word "corpus" refers only to this validated output store; the input vulnerability source
is the Vulnerability-Module Library at [`pipeline.modules`][pipeline.modules].

[`ValidatedScenarioCorpus`][pipeline.corpus.writer.ValidatedScenarioCorpus] is the writer: it
gates every entry on **two consecutive PASS** runs (PLAN.md §12.3) and lays each bundle out in
a documented, reloadable layout.
"""

from pipeline.corpus.writer import (
    DEFAULT_CORPUS_DIR,
    REQUIRED_CONSECUTIVE_PASSES,
    CorpusEntry,
    ValidatedScenarioCorpus,
    two_consecutive_pass,
)

__all__ = [
    "DEFAULT_CORPUS_DIR",
    "REQUIRED_CONSECUTIVE_PASSES",
    "CorpusEntry",
    "ValidatedScenarioCorpus",
    "two_consecutive_pass",
]
