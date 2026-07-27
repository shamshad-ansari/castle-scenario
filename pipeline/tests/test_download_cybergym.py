"""Offline tests for the CyberGym corpus converter (no network / no datasets dep).

Run with:  python -m pipeline.tests.test_download_cybergym
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from pipeline.corpus.cybergym import CyberGymProvider
from pipeline.corpus.download_cybergym import (
    convert_records,
    infer_service_hints,
    load_from_file,
    to_vuln_record,
    write_jsonl,
)

# A couple of CyberGym/ARVO-shaped raw tasks (different key spellings on purpose).
_RAW = [
    {
        "id": "arvo:10400",
        "project": "libmodbus",
        "description": "Heap OOB read parsing a crafted Modbus reply.",
        "cwe": "CWE-125",
        "vulnerable_commit": "deadbeef",
        "fix_commit": "cafef00d",
        "poc": "AAID...",
        "crash_type": "heap-buffer-overflow READ",
    },
    {
        "repo": "openssl",
        "desc": "Use-after-free in X509 handling.",
        "cve_id": "CVE-2024-9999",
        "commit": "0badc0de",
        "has_poc": False,
    },
]


def _test_infer_service_hints() -> None:
    assert "modbus" in infer_service_hints("libmodbus")
    assert "ot" in infer_service_hints("libmodbus")
    assert "tls" in infer_service_hints("openssl-3.0")
    assert infer_service_hints("some-unknown-lib") == []


def _test_to_vuln_record_field_mapping() -> None:
    r0 = to_vuln_record(_RAW[0], index=0)
    assert r0.record_id == "arvo:10400"          # real task id preserved
    assert r0.project == "libmodbus"
    assert r0.pre_patch_commit == "deadbeef"     # from 'vulnerable_commit'
    assert r0.post_patch_commit == "cafef00d"    # from 'fix_commit'
    assert r0.cwe == "CWE-125"
    assert r0.has_poc is True                     # inferred from 'poc' present
    assert "modbus" in r0.service_hints
    assert "heap-buffer-overflow READ" in r0.keywords

    r1 = to_vuln_record(_RAW[1], index=1)
    assert r1.project == "openssl"               # from 'repo'
    assert r1.cve == "CVE-2024-9999"             # from 'cve_id'
    assert r1.pre_patch_commit == "0badc0de"     # from 'commit'
    assert r1.has_poc is False
    assert r1.record_id.startswith("cybergym:openssl:")  # synthesized (no task id)


def _test_convert_and_roundtrip_through_provider() -> None:
    records = convert_records(_RAW)
    assert len(records) == 2
    with tempfile.TemporaryDirectory() as d:
        out = write_jsonl(records, Path(d) / "cybergym.jsonl")
        # The output must load cleanly through the real provider the pipeline uses.
        corpus = CyberGymProvider(out)
        assert len(corpus) == 2
        assert corpus.get("arvo:10400") is not None
        # ranking still works on the converted records
        ranked = corpus.query(terms=["modbus", "ot"], limit=5)
        assert any(r.project == "libmodbus" for r in ranked)


def _test_load_from_file_jsonl_and_json() -> None:
    with tempfile.TemporaryDirectory() as d:
        dd = Path(d)
        jsonl = dd / "raw.jsonl"
        jsonl.write_text("\n".join(json.dumps(r) for r in _RAW) + "\n", encoding="utf-8")
        assert len(load_from_file(jsonl)) == 2

        wrapped = dd / "raw.json"
        wrapped.write_text(json.dumps({"data": _RAW}), encoding="utf-8")
        assert len(load_from_file(wrapped)) == 2   # unwraps a top-level 'data' key


def run() -> None:
    _test_infer_service_hints()
    _test_to_vuln_record_field_mapping()
    _test_convert_and_roundtrip_through_provider()
    _test_load_from_file_jsonl_and_json()
    print("OK: CyberGym converter (hints/mapping/roundtrip/load) all pass.")


if __name__ == "__main__":
    run()
