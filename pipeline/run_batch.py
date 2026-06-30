"""Batch scenario runner (ARCHITECTURE_RESEARCH.md, Priority 4).

Drives Stage 1 over **many topologies at once**: given a set of RAMPART
``openstack_config_generator`` YAMLs (e.g. the N random topologies a RAMPART
``VariableTopologyGenerator`` emits) and one natural-language request, it runs the Scenario
Creation Agent against each fixed topology and writes one scenario per topology — the path to a
diverse, corpus-scale scenario set without hand-crafting each topology.

```
N RAMPART topology YAMLs  ─┐
                           ├─►  for each: load_rampart_yaml + agent.create(req, topology=…)  ─►  N scenario.json
one NL request  ───────────┘                                                                     + batch_manifest.json
```

The request is parsed **once** and reused across all topologies (saving N parse calls). The core
[`run_batch`][pipeline.run_batch.run_batch] takes an injected agent so the orchestration is
unit-tested offline; ``main`` wires up the real Anthropic-backed agent.

Usage:
    python -m pipeline.run_batch \\
      --request "Add 2 zero-days targeting OT assets, lateral movement across 3 subnets" \\
      --topology-dir ./rampart_topologies \\
      --out-dir ./scenarios --emit-heat
"""

from __future__ import annotations

import argparse
import glob as _glob
import json
import os
import sys
from pathlib import Path
from typing import Callable, List, Sequence, Union

from pipeline.run_scenario_creation import _load_dotenv

from pipeline.agents.scenario_creation import ScenarioCreationAgent
from pipeline.corpus.cybergym import CyberGymProvider
from pipeline.schema.models import ScenarioRequest, Topology
from pipeline.topology.catalog import to_heat_dict
from pipeline.topology.rampart import load_rampart_yaml


def discover_topologies(paths: Sequence[Union[str, Path]]) -> List[Path]:
    """Expand a mix of files, directories, and globs into a sorted list of topology YAML paths."""
    found: List[Path] = []
    for p in paths:
        sp = str(p)
        pp = Path(sp)
        if pp.is_dir():
            found += sorted(q for q in pp.iterdir() if q.suffix in {".yaml", ".yml"})
        elif any(ch in sp for ch in "*?["):
            # stdlib glob handles both absolute and relative patterns; Path().glob rejects
            # absolute patterns ("Non-relative patterns are unsupported").
            found += sorted(Path(g) for g in _glob.glob(sp))
        elif pp.exists():
            found.append(pp)
        else:
            raise FileNotFoundError(f"topology path not found: {sp}")
    # de-dupe, preserve order
    seen, out = set(), []
    for f in found:
        if f not in seen:
            seen.add(f)
            out.append(f)
    return out


def run_batch(
    topology_paths: Sequence[Union[str, Path]],
    request: Union[str, ScenarioRequest],
    agent: ScenarioCreationAgent,
    out_dir: Union[str, Path],
    *,
    emit_heat: bool = False,
    loader: Callable[[Union[str, Path]], Topology] = load_rampart_yaml,
) -> List[dict]:
    """Generate one scenario per topology. Returns a per-topology result summary (also written
    to ``out_dir/batch_manifest.json``).

    Args:
        topology_paths: RAMPART topology YAMLs (already discovered/expanded).
        request: Raw NL text (parsed once) or a pre-parsed `ScenarioRequest`.
        agent: A `ScenarioCreationAgent` (or any object exposing ``parse_request`` + ``create``).
        out_dir: Directory to write ``<stem>.scenario.json`` (+ ``<stem>.heat.yaml`` if emit_heat).
        emit_heat: Also write the Heat handoff per scenario.
        loader: Topology loader (injectable for testing).
    """
    req = request if isinstance(request, ScenarioRequest) else agent.parse_request(request)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    results: List[dict] = []
    for tp in topology_paths:
        tp = Path(tp)
        # A batch processes many independent topologies; a single malformed one (bad YAML,
        # missing image/flavor) must not abort the whole run — record it and keep going.
        try:
            topology = loader(tp)
            result = agent.create(req, topology=topology)
        except Exception as exc:  # noqa: BLE001 - per-topology isolation is the point
            results.append({
                "topology": str(tp),
                "scenario": None,
                "contract_valid": False,
                "attempts": 0,
                "problems": [f"generation failed: {exc}"],
                "error": str(exc),
            })
            continue

        scen_path = out / f"{tp.stem}.scenario.json"
        scen_path.write_text(result.scenario.model_dump_json(indent=2) + "\n", encoding="utf-8")

        entry = {
            "topology": str(tp),
            "scenario": str(scen_path),
            "contract_valid": result.contract_valid,
            "attempts": result.attempts,
            "problems": list(result.problems),
        }
        if emit_heat:
            import yaml  # local import; only needed for this flag

            heat_path = out / f"{tp.stem}.heat.yaml"
            heat_path.write_text(
                yaml.safe_dump(to_heat_dict(result.scenario.topology), sort_keys=False),
                encoding="utf-8",
            )
            entry["heat"] = str(heat_path)
        results.append(entry)

    (out / "batch_manifest.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    return results


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Run Stage 1 over many RAMPART topologies.")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--request", help="Natural-language scenario request (parsed once, reused).")
    src.add_argument("--request-file", help="File containing the request text.")
    tsrc = p.add_mutually_exclusive_group(required=True)
    tsrc.add_argument("--topology-dir", help="Directory of RAMPART topology YAMLs.")
    tsrc.add_argument("--topologies", nargs="+", help="Explicit topology YAML paths / globs.")
    p.add_argument("--out-dir", default="scenarios", help="Output directory (default: ./scenarios).")
    p.add_argument("--corpus", help="Path to a CyberGym JSONL export (default: bundled seed).")
    p.add_argument("--emit-heat", action="store_true", help="Also write a Heat handoff per scenario.")
    p.add_argument("--model", default=None, help="Override the Anthropic model id.")
    p.add_argument("--max-repair-attempts", type=int, default=3, help="Self-correction attempts.")
    return p


def main(argv=None) -> int:
    _load_dotenv()
    args = _build_parser().parse_args(argv)

    key = os.environ.get("ANTHROPIC_API_KEY", "")
    if not key or "REPLACE_ME" in key:
        print("[batch] ANTHROPIC_API_KEY is not set (or still the placeholder).", file=sys.stderr)
        return 1

    request_text = args.request or Path(args.request_file).read_text(encoding="utf-8")
    try:
        topo_paths = discover_topologies([args.topology_dir] if args.topology_dir else args.topologies)
    except FileNotFoundError as exc:
        print(f"[batch] {exc}", file=sys.stderr)
        return 1
    if not topo_paths:
        print("[batch] no topology YAMLs found.", file=sys.stderr)
        return 1

    corpus = CyberGymProvider(args.corpus)
    agent_kwargs = {"max_repair_attempts": args.max_repair_attempts}
    if args.model:
        agent_kwargs["model"] = args.model
    agent = ScenarioCreationAgent(corpus, **agent_kwargs)

    print(f"[batch] {len(topo_paths)} topologies, corpus={len(corpus)} records", file=sys.stderr)
    results = run_batch(
        topo_paths, request_text, agent, args.out_dir, emit_heat=args.emit_heat
    )

    valid = sum(1 for r in results if r["contract_valid"])
    print(f"[batch] wrote {len(results)} scenarios to {args.out_dir} ({valid} valid)", file=sys.stderr)
    for r in results:
        flag = "ok " if r["contract_valid"] else "BAD"
        print(f"  [{flag}] {Path(r['topology']).name} -> {Path(r['scenario']).name} "
              f"(attempts={r['attempts']}, problems={len(r['problems'])})", file=sys.stderr)
    return 0 if valid == len(results) else 2


if __name__ == "__main__":
    raise SystemExit(main())
