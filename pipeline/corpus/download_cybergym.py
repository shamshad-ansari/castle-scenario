"""Fetch + convert the full CyberGym corpus into the JSONL shape this pipeline reads.

Only a 12-record seed ships in-repo. The real dataset is **1,507 vulnerabilities across 188
projects** ([sunblaze-ucb/cybergym on HuggingFace](https://huggingface.co/datasets/sunblaze-ucb/cybergym),
[paper arXiv:2506.02548](https://arxiv.org/abs/2506.02548)). This script converts CyberGym tasks
into one [`VulnRecord`][pipeline.corpus.base.VulnRecord] JSON per line — the exact format
[`CyberGymProvider`][pipeline.corpus.cybergym.CyberGymProvider] loads via ``--corpus``.

Two sources:
  * ``--from-huggingface`` — load with the optional ``datasets`` library (needs network + that dep).
  * ``--from-file PATH``   — convert an already-downloaded CyberGym JSON / JSONL export (offline).

The field mapping ([`to_vuln_record`][pipeline.corpus.download_cybergym.to_vuln_record]) is
**defensive**: CyberGym/ARVO task schemas vary, so it reads several candidate key names per field
and falls back sensibly. CyberGym tasks don't carry our ``service_hints`` bridge layer, so we
*infer* hints from the project name ([`infer_service_hints`][pipeline.corpus.download_cybergym.infer_service_hints]);
review/curate them for projects you actually deploy. Run a quick check after converting:

    python -m pipeline.corpus.download_cybergym --from-file cybergym_raw.jsonl --out cybergym.jsonl
    python -m pipeline.run_scenario_creation --corpus cybergym.jsonl --request "..." --out s.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Iterable, List, Optional, Sequence

from pipeline.corpus.base import VulnRecord

# project-name fragment -> inferred deployable-service hints. Mirrors the curated seed.
_PROJECT_HINTS = {
    "modbus": ["modbus", "ot", "scada", "plc", "hmi"],
    "openssl": ["tls", "web", "pki", "x509"],
    "boringssl": ["tls", "web", "pki"],
    "gnutls": ["tls", "web", "pki"],
    "openldap": ["ldap", "directory", "domain_controller", "active-directory"],
    "libxml2": ["xml", "web", "soap", "document-upload"],
    "expat": ["xml", "web", "soap"],
    "curl": ["web", "http-client", "ssrf"],
    "c-ares": ["dns", "resolver", "domain_controller"],
    "freerdp": ["rdp", "remote-desktop", "workstation"],
    "libpng": ["image", "file-parsing", "workstation"],
    "libtiff": ["image", "file-parsing", "workstation", "email-attachment"],
    "libjpeg": ["image", "file-parsing", "workstation"],
    "sqlite": ["database", "backend", "web", "sql"],
    "zlib": ["compression", "web", "generic"],
    "ffmpeg": ["media", "file-parsing", "streaming"],
    "binutils": ["file-parsing", "binary", "workstation"],
    "qemu": ["emulation", "virtualization"],
    "openexr": ["image", "file-parsing"],
    "harfbuzz": ["font", "file-parsing", "web"],
}


def infer_service_hints(project: str) -> List[str]:
    """Best-effort deployable-service hints from a project name. Empty list if nothing matches."""
    p = (project or "").lower()
    for frag in sorted(_PROJECT_HINTS, key=len, reverse=True):
        if frag in p:
            return list(_PROJECT_HINTS[frag])
    return []


def _first(raw: dict, keys: Sequence[str], default=None):
    for k in keys:
        if k in raw and raw[k] not in (None, ""):
            return raw[k]
    return default


def to_vuln_record(raw: dict, *, index: Optional[int] = None) -> VulnRecord:
    """Map one CyberGym/ARVO-shaped task dict onto a `VulnRecord` (defensive about key names)."""
    project = str(_first(raw, ["project", "repo", "package", "proj"], "unknown"))
    task_id = _first(raw, ["id", "task_id", "arvo_id", "oss_fuzz_id"])
    record_id = str(task_id) if task_id else f"cybergym:{project}:{(index or 0):04d}"
    if ":" not in record_id:
        record_id = f"cybergym:{record_id}"

    description = str(_first(raw, ["description", "desc", "text", "summary", "commit_message"], "")).strip()
    has_poc = _first(raw, ["has_poc", "poc_available"])
    if has_poc is None:
        has_poc = bool(_first(raw, ["poc", "poc_input", "ground_truth_poc"]))

    keywords = [project]
    crash_type = _first(raw, ["crash_type", "sanitizer", "bug_type"])
    if crash_type:
        keywords.append(str(crash_type))

    return VulnRecord(
        record_id=record_id,
        source="cybergym",
        project=project,
        description=description or project,
        language=_first(raw, ["language", "lang"]),
        cwe=_first(raw, ["cwe", "cwe_id"]),
        cve=_first(raw, ["cve", "cve_id"]),
        severity=str(_first(raw, ["severity"], "high")),
        pre_patch_commit=_first(raw, ["pre_patch_commit", "vul_commit", "vulnerable_commit", "commit"]),
        post_patch_commit=_first(raw, ["post_patch_commit", "fix_commit", "patch_commit", "patched_commit"]),
        has_poc=bool(has_poc),
        service_hints=infer_service_hints(project),
        keywords=keywords,
    )


def convert_records(raws: Iterable[dict]) -> List[VulnRecord]:
    """Convert an iterable of raw task dicts into VulnRecords, de-duplicating by record_id."""
    seen: set = set()
    out: List[VulnRecord] = []
    for i, raw in enumerate(raws):
        rec = to_vuln_record(raw, index=i)
        if rec.record_id in seen:
            rec = rec.model_copy(update={"record_id": f"{rec.record_id}:{i:04d}"})
        seen.add(rec.record_id)
        out.append(rec)
    return out


def write_jsonl(records: Sequence[VulnRecord], path: str | Path) -> Path:
    """Write records as one VulnRecord JSON per line (the CyberGymProvider input format)."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(rec.model_dump_json() + "\n")
    return p


def load_from_file(path: str | Path) -> List[dict]:
    """Read raw task dicts from a local .jsonl (one object per line) or .json (list/dict) export."""
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix == ".jsonl":
        return [json.loads(line) for line in text.splitlines() if line.strip() and not line.startswith("#")]
    data = json.loads(text)
    if isinstance(data, dict):
        # Some exports wrap rows under a top-level key.
        for key in ("data", "rows", "records", "tasks"):
            if isinstance(data.get(key), list):
                return data[key]
        return [data]
    return data


def load_from_huggingface(split: str = "test", limit: Optional[int] = None) -> List[dict]:
    """Load CyberGym tasks from HuggingFace (needs the optional ``datasets`` dependency + network)."""
    try:
        from datasets import load_dataset
    except ImportError as exc:  # pragma: no cover - optional dep
        raise ImportError(
            "Loading from HuggingFace needs the 'datasets' package: pip install datasets"
        ) from exc
    ds = load_dataset("sunblaze-ucb/cybergym", split=split)  # pragma: no cover - network
    rows = ds if limit is None else ds.select(range(min(limit, len(ds))))
    return [dict(r) for r in rows]


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Convert the CyberGym corpus into pipeline JSONL.")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--from-huggingface", action="store_true", help="Load via the datasets library.")
    src.add_argument("--from-file", help="Convert a local CyberGym JSON/JSONL export instead.")
    p.add_argument("--split", default="test", help="HuggingFace split (default: test).")
    p.add_argument("--limit", type=int, default=None, help="Only convert the first N tasks.")
    p.add_argument("--out", default="cybergym.jsonl", help="Output JSONL path (default: cybergym.jsonl).")
    return p


def main(argv=None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.from_huggingface:
            raws = load_from_huggingface(split=args.split, limit=args.limit)
        else:
            raws = load_from_file(args.from_file)
            if args.limit is not None:
                raws = raws[: args.limit]
    except (ImportError, FileNotFoundError) as exc:
        print(f"[download-cybergym] {exc}", file=sys.stderr)
        return 1

    records = convert_records(raws)
    out = write_jsonl(records, args.out)
    hinted = sum(1 for r in records if r.service_hints)
    print(
        f"[download-cybergym] wrote {len(records)} records to {out} "
        f"({hinted} with inferred service_hints — review before deploying).",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
