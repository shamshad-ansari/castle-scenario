"""Vulnerability-Module Library — the pipeline's input vulnerability source.

The Scenario Creation Agent draws vulnerabilities from this library rather than inventing them,
referencing each by ``module_id``. A module is one vulnerability per service or host that the
Deployment Agent can stand up and that ships with a ground-truth exploit. Under the native pivot
(ADR 0013) a module's recipe is an Ansible role under ``deploy_native/roles/``, named by
``deploy_method.ref``; the ``native_service`` / ``native_config`` deploy kinds select it.

[`ModuleProvider`][pipeline.modules.base.ModuleProvider] is the generic adapter interface;
[`ModuleLibraryProvider`][pipeline.modules.library.ModuleLibraryProvider] is the default,
file-backed implementation (the bundled ``seed/modules.jsonl`` by default) and
[`InMemoryModuleProvider`][pipeline.modules.library.InMemoryModuleProvider] backs the library
with an in-memory list for tests and programmatic assembly.

This package is the input library; the output store of validated scenarios lives in
``pipeline.corpus``.
"""

from pipeline.modules.base import (
    NATIVE_KINDS,
    NETWORK_SERVICE_KINDS,
    DeployMethod,
    ModuleProvider,
    ModuleRecord,
    rank_records,
)
from pipeline.modules.library import InMemoryModuleProvider, ModuleLibraryProvider

__all__ = [
    "DeployMethod",
    "ModuleProvider",
    "ModuleRecord",
    "ModuleLibraryProvider",
    "InMemoryModuleProvider",
    "rank_records",
    "NATIVE_KINDS",
    "NETWORK_SERVICE_KINDS",
]
