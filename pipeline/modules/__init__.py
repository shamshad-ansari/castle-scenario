"""Vulnerability-Module Library — the pipeline's input vulnerability source.

The Scenario Creation Agent draws vulnerabilities from this library rather than inventing
them, referencing each by ``module_id``. A module is one vulnerability per service or
container that ``castle-vm`` can deploy and that ships with a ground-truth exploit — a Vulhub
compose, a native castle role such as ``vulnerable_adcs``, or a pinned vulnerable image.

[`ModuleProvider`][pipeline.modules.base.ModuleProvider] is the generic adapter interface;
implement it to back the library with a different store.
[`ModuleLibraryProvider`][pipeline.modules.library.ModuleLibraryProvider] is the default
implementation, backed by a JSONL file (the bundled ``seed/modules.jsonl`` by default).

This package is the input library; the output store of validated scenarios lives in
``pipeline.corpus``.
"""

from pipeline.modules.base import DeployMethod, ModuleProvider, ModuleRecord, rank_records
from pipeline.modules.library import ModuleLibraryProvider
from pipeline.modules.vulhub_catalog import (
    VULHUB_CVE_MAP,
    VULHUB_PROJECT_MAP,
    vulhub_ref,
)

__all__ = [
    "DeployMethod",
    "ModuleProvider",
    "ModuleRecord",
    "ModuleLibraryProvider",
    "rank_records",
    "VULHUB_CVE_MAP",
    "VULHUB_PROJECT_MAP",
    "vulhub_ref",
]
