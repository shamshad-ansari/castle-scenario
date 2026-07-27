"""CLI for the Scenario Creation Agent.

Examples:
    # From a natural-language request, write the scenario JSON:
    python -m pipeline.run_scenario_creation \\
      --request "Create a medium-complexity scenario with OT assets, Active Directory, and \\
2 software zero-days, requiring lateral movement through 3 subnets." \\
      --out scenario.json

    # Use the full CyberGym export instead of the offline seed, and also dump the Heat handoff:
    python -m pipeline.run_scenario_creation --request-file req.txt \\
      --corpus /data/cybergym.jsonl --emit-heat heat.yaml --out scenario.json

Requires ANTHROPIC_API_KEY in the environment.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path


def _load_dotenv() -> None:
    """Load a repo-root .env into the environment (so ANTHROPIC_API_KEY is picked up).

    Uses python-dotenv if installed; otherwise does a tiny built-in parse so the .env still
    works with just the core requirements. An already-set ANTHROPIC_API_KEY is not overridden.
    """
    env_path = Path(__file__).resolve().parent.parent / ".env"
    if not env_path.exists():
        return
    try:
        from dotenv import load_dotenv

        # override=True so the .env wins even if a stale ANTHROPIC_API_KEY is already exported
        # in the shell (otherwise the exported value silently shadows the .env).
        load_dotenv(env_path, override=True)
        return
    except ImportError:
        pass
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        os.environ[key.strip()] = val.strip().strip('"').strip("'")


_load_dotenv()

from pipeline.agents.scenario_creation import ScenarioCreationAgent
from pipeline.corpus.cybergym import CyberGymProvider
from pipeline.topology.catalog import to_heat_dict
from pipeline.topology.rampart import load_rampart_yaml


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Generate a validated scenario from a request.")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--request", help="Natural-language scenario request.")
    src.add_argument("--request-file", help="File containing the request text.")
    p.add_argument("--corpus", help="Path to a CyberGym JSONL export (default: bundled seed).")
    p.add_argument(
        "--topology",
        help=(
            "Path to a RAMPART openstack_config_generator YAML. When given, the agent overlays "
            "assets/vulns/attack-paths onto this fixed topology instead of choosing a base "
            "template."
        ),
    )
    p.add_argument("--out", help="Where to write the scenario JSON (default: stdout).")
    p.add_argument("--emit-heat", help="Also write the Heat handoff (YAML) to this path.")
    p.add_argument("--model", default=None, help="Override the Anthropic model id.")
    p.add_argument(
        "--max-repair-attempts", type=int, default=3, help="Self-correction attempts (default 3)."
    )
    return p


def main(argv=None) -> int:
    args = _build_parser().parse_args(argv)

    key = os.environ.get("ANTHROPIC_API_KEY", "")
    if not key or "REPLACE_ME" in key:
        print(
            "[scenario-creation] ANTHROPIC_API_KEY is not set (or still the placeholder).\n"
            "  Edit the .env file at the repo root and put your real key there, e.g.:\n"
            "    ANTHROPIC_API_KEY=sk-ant-...\n"
            "  Get a key at https://console.anthropic.com/settings/keys",
            file=sys.stderr,
        )
        return 1

    request_text = args.request or Path(args.request_file).read_text(encoding="utf-8")

    corpus = CyberGymProvider(args.corpus)
    agent_kwargs = {"max_repair_attempts": args.max_repair_attempts}
    if args.model:
        agent_kwargs["model"] = args.model
    agent = ScenarioCreationAgent(corpus, **agent_kwargs)

    topology = None
    if args.topology:
        if not Path(args.topology).exists():
            print(f"[scenario-creation] topology file not found: {args.topology}", file=sys.stderr)
            return 1
        topology = load_rampart_yaml(args.topology)
        print(
            f"[scenario-creation] loaded RAMPART topology '{topology.base_template}' "
            f"({len(topology.hosts)} hosts, {len(topology.subnets)} subnets)",
            file=sys.stderr,
        )

    print(f"[scenario-creation] corpus={getattr(corpus, '__len__', lambda: '?')()} records", file=sys.stderr)
    result = agent.create(request_text, topology=topology)

    scenario_json = result.scenario.model_dump_json(indent=2)
    if args.out:
        Path(args.out).write_text(scenario_json + "\n", encoding="utf-8")
        print(f"[scenario-creation] wrote {args.out}", file=sys.stderr)
    else:
        print(scenario_json)

    if args.emit_heat:
        import yaml  # local import; only needed for this flag

        heat = to_heat_dict(result.scenario.topology)
        Path(args.emit_heat).write_text(yaml.safe_dump(heat, sort_keys=False), encoding="utf-8")
        print(f"[scenario-creation] wrote Heat handoff {args.emit_heat}", file=sys.stderr)

    # Report
    print(
        f"[scenario-creation] attempts={result.attempts} "
        f"contract_valid={result.contract_valid} "
        f"candidates_considered={len(result.candidates)}",
        file=sys.stderr,
    )
    if result.problems:
        print("[scenario-creation] UNRESOLVED contract problems:", file=sys.stderr)
        for prob in result.problems:
            print(f"  - {prob}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
