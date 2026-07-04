"""File-backed Vulnerability-Module Library provider.

Reads [`ModuleRecord`][pipeline.modules.base.ModuleRecord] entries from a JSONL file, one
module per line. With no path it loads the bundled seed (``seed/modules.jsonl``) so the rest
of the pipeline is runnable and testable offline; point it at a larger file to grow the
library.

To add a module, append one JSON line with the ``ModuleRecord`` fields. Each module must be
something ``castle-vm`` can deploy (a Vulhub compose, a native role, or — rarely — a pinned
image) and that we can exploit with a documented ground-truth command. For a ``vulhub``
module, take the compose path from
[`vulhub_catalog`][pipeline.modules.vulhub_catalog] (``vulhub_ref``) so the
``deploy_method.ref`` is a real Vulhub directory; a test guards this agreement.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, List, Optional

from pipeline.modules.base import ModuleProvider, ModuleRecord

_SEED_PATH = Path(__file__).parent / "seed" / "modules.jsonl"


class ModuleLibraryProvider(ModuleProvider):
    """Loads modules from a JSONL file (one [`ModuleRecord`][pipeline.modules.base.ModuleRecord] per line)."""

    def __init__(self, path: Optional[os.PathLike | str] = None) -> None:
        self.path = Path(path) if path else _SEED_PATH
        self._records: List[ModuleRecord] = self._load(self.path)
        self._by_id: Dict[str, ModuleRecord] = {r.module_id: r for r in self._records}

    @staticmethod
    def _load(path: Path) -> List[ModuleRecord]:
        if not path.exists():
            raise FileNotFoundError(f"module library not found: {path}")
        records: List[ModuleRecord] = []
        with path.open("r", encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, 1):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    records.append(ModuleRecord.model_validate_json(line))
                except Exception as exc:  # surface the bad line, keep loading the rest
                    raise ValueError(f"{path}:{lineno}: invalid module record: {exc}") from exc
        return records

    def all(self) -> List[ModuleRecord]:
        return list(self._records)

    def get(self, module_id: str) -> Optional[ModuleRecord]:
        return self._by_id.get(module_id)

    def __len__(self) -> int:
        return len(self._records)
