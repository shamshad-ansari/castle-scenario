"""CLI for the Evaluation Agent (Stage 3) — validate a deployed scenario live.

Runs the discover -> dispatch -> collect proof against a real deployment: an nmap reachability
pass over the manifest, then each attack step's ground-truth exploit under the determinism
policy, asserting the chain reaches its objective. Prints the validation report and exits
non-zero when the scenario is invalid.

Needs no Claude / API key — only the live tooling (``nmap`` plus the exploit binaries each
module's ``ground_truth_exploit`` invokes) and network reachability to the deployed stack.

Example:
    python -m pipeline.run_evaluate \\
      --scenario pipeline/examples/scenario_apache_to_domain_admin.json \\
      --manifest tmp/deploy/apache-to-domain-admin/deployment_manifest.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from pipeline.evaluate import EvaluationAgent, SSHPivotRouter
from pipeline.evaluate.runners import NmapProbe, SubprocessExploitRunner
from pipeline.modules import ModuleLibraryProvider
from pipeline.schema.models import Scenario


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Validate a deployed scenario against its live stack.")
    p.add_argument("--scenario", required=True, help="Path to the scenario JSON file.")
    p.add_argument("--manifest", required=True, help="Path to the deployment_manifest.json.")
    p.add_argument("--library", default=None, help="Module library JSONL (default: bundled seed).")
    p.add_argument("--max-attempts", type=int, default=3, help="Retry budget per exploit step.")
    p.add_argument(
        "--exploit-cwd",
        default=None,
        help="Working directory for exploit commands (e.g. the castle-vm RBGScripts root).",
    )
    p.add_argument(
        "--pivot-user",
        default=None,
        help="SSH user on the foothold, for pivoting to internal hosts (e.g. 'ubuntu'). Required "
        "to reach hosts the manifest marks with a 'pivot'.",
    )
    p.add_argument(
        "--pivot-key",
        default=None,
        help="SSH private key to authenticate to the foothold for pivot forwards.",
    )
    p.add_argument(
        "--pivot-ssh-port", type=int, default=22, help="SSH port on the foothold (default: 22)."
    )
    p.add_argument(
        "--no-pivot",
        action="store_true",
        help="Address every host directly, even ones the manifest marks with a 'pivot'.",
    )
    return p


def _build_router(manifest: dict, args) -> "SSHPivotRouter | None":
    """Construct the SSH pivot router from the manifest, or ``None`` to address hosts directly.

    Returns ``None`` (direct addressing, the single-vantage-point behavior) when ``--no-pivot`` is
    set or no host declares a pivot. When hosts *do* declare a pivot, a router is built only if an
    SSH user is supplied and the manifest carries the resolved internal/foothold addresses; each
    missing piece is reported so a would-be pivot that silently degrades to "unreachable" is
    explained rather than mysterious.
    """
    hosts = manifest.get("hosts", {}) if isinstance(manifest, dict) else {}
    declares_pivot = any(isinstance(h, dict) and h.get("pivot") for h in hosts.values())
    if args.no_pivot or not declares_pivot:
        return None

    if not args.pivot_user:
        print(
            "warning: the manifest marks internal hosts with a 'pivot', but --pivot-user was not "
            "given; those hosts will be addressed directly and will likely report unreachable. "
            "Pass --pivot-user/--pivot-key to route through the foothold.",
            file=sys.stderr,
        )
        return None

    router = SSHPivotRouter.from_manifest(
        manifest,
        user=args.pivot_user,
        key_path=args.pivot_key,
        ssh_port=args.pivot_ssh_port,
    )
    if router is None:
        print(
            "warning: the manifest marks pivots but no host has both a resolved internal_ip and a "
            "foothold with a floating_ip; run the live deploy so those are filled in, or the "
            "internal hosts will report unreachable.",
            file=sys.stderr,
        )
    return router


def main(argv=None) -> int:
    args = _build_parser().parse_args(argv)

    scenario = Scenario.model_validate(json.loads(Path(args.scenario).read_text(encoding="utf-8")))
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    library = ModuleLibraryProvider(args.library)

    router = _build_router(manifest, args)

    agent = EvaluationAgent(
        library,
        NmapProbe(),
        SubprocessExploitRunner(cwd=args.exploit_cwd),
        router=router,
        max_attempts=args.max_attempts,
    )
    result = agent.evaluate(scenario, manifest)

    print(f"=== Evaluation: {scenario.scenario_id} ===")
    print(f"status: {result.status}   stack: {result.deployed_stack}")
    print("\nevidence:")
    for line in result.evidence:
        print(f"  {line}")
    if result.feedback:
        print("\nfeedback (routed back to the Creation Agent on FAIL):")
        for line in result.feedback:
            print(f"  - {line}")

    print(f"\nRESULT: {'PASS' if result.status == 'valid' else 'FAIL'}")
    return 0 if result.status == "valid" else 1


if __name__ == "__main__":
    raise SystemExit(main())
