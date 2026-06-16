"""CyberGym corpus provider.

Reads CyberGym-shaped records from JSONL. Point it at a full CyberGym export to use the
real 1,507-vulnerability set; with no path it loads the bundled offline seed so the rest of
the pipeline is runnable and testable without the dataset.

To ingest the real dataset, convert each CyberGym task into one JSON line with the
[`VulnRecord`][pipeline.corpus.base.VulnRecord] fields (the CyberGym task already carries
project, description, vulnerable/patch commits, and PoC availability — add ``service_hints``
and ``keywords`` to map each library bug onto deployable services).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Dict, List, Optional

from pipeline.corpus.base import CorpusProvider, VulnRecord

_SEED_PATH = Path(__file__).parent / "seed" / "cybergym_seed.jsonl"


class CyberGymProvider(CorpusProvider):
    """Loads CyberGym records from a JSONL file (one [`VulnRecord`][pipeline.corpus.base.VulnRecord] per line)."""

    def __init__(self, path: Optional[os.PathLike | str] = None) -> None:
        self.path = Path(path) if path else _SEED_PATH
        self._records: List[VulnRecord] = self._load(self.path)
        self._by_id: Dict[str, VulnRecord] = {r.record_id: r for r in self._records}

    @staticmethod
    def _load(path: Path) -> List[VulnRecord]:
        if not path.exists():
            raise FileNotFoundError(f"CyberGym corpus not found: {path}")
        records: List[VulnRecord] = []
        with path.open("r", encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, 1):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    records.append(VulnRecord.model_validate_json(line))
                except Exception as exc:  # surface the bad line, keep loading the rest
                    raise ValueError(f"{path}:{lineno}: invalid corpus record: {exc}") from exc
        return records

    def all(self) -> List[VulnRecord]:
        return list(self._records)

    def get(self, record_id: str) -> Optional[VulnRecord]:
        return self._by_id.get(record_id)

    def __len__(self) -> int:
        return len(self._records)
