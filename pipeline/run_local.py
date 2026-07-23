"""CLI for the local docker-compose loop — run and check the whole pipeline on this machine.

This is the fast, OpenStack-free way to exercise creation -> deployment -> evaluation. It writes
the deployment artifacts (offline, like ``run_deploy`` without ``--live``), then brings every
Vulhub module in the scenario up locally with ``docker compose up`` — each on a collision-free
dynamic host port published on ``127.0.0.1`` — and, with ``--evaluate``, runs the Evaluation Agent
straight against those local containers.

Only the Vulhub (Linux/container) modules of a scenario run here; ``castle_role`` modules (Active
Directory, ADCS, ...) need the real OpenStack range and are reported unreachable, which is expected.
The all-Linux example scenario is a clean end-to-end slice:

    python -m pipeline.run_local \\
      --scenario pipeline/examples/scenario_linux_pivot.json --evaluate

    # tear the local containers back down when done:
    python -m pipeline.run_local \\
      --scenario pipeline/examples/scenario_linux_pivot.json --down

Needs only ``docker`` (with the compose plugin) and ``git`` locally; ``--evaluate`` additionally
needs ``nmap`` and whatever binaries each module's ground_truth_exploit invokes. No Claude / API key.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from pipeline.deploy import DeploymentAgent, DeploymentError
from pipeline.deploy.local import DEFAULT_WORKDIR, LocalComposeDeployer, LocalComposeError
from pipeline.evaluate import EvaluationAgent
from pipeline.evaluate.runners import NmapProbe, SubprocessExploitRunner
from pipeline.modules import ModuleLibraryProvider
from pipeline.schema.models import Scenario


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Bring a scenario's Vulhub services up locally and (optionally) evaluate them."
    )
    p.add_argument("--scenario", required=True, help="Path to a scenario JSON file.")
    p.add_argument("--out", default="tmp/deploy", help="Output directory for deployment artifacts.")
    p.add_argument("--library", default=None, help="Module library JSONL (default: bundled seed).")
    p.add_argument(
        "--workdir",
        default=str(DEFAULT_WORKDIR),
        help=f"Working area for the local Vulhub checkout (default: {DEFAULT_WORKDIR}).",
    )
    p.add_argument(
        "--evaluate",
        action="store_true",
        help="After the services are up, run the Evaluation Agent against them.",
    )
    p.add_argument(
        "--down",
        action="store_true",
        help="Tear down the local compose stacks for this scenario and exit.",
    )
    p.add_argument("--max-attempts", type=int, default=3, help="Retry budget per exploit step.")
    p.add_argument(
        "--exploit-cwd",
        default=None,
        help="Working directory for exploit commands (e.g. the castle-vm RBGScripts root).",
    )
    p.add_argument("--no-poc-mode", action="store_true", help="Allow image_version deploy methods.")
    return p


def main(argv=None) -> int:
    args = _build_parser().parse_args(argv)

    scenario = Scenario.model_validate(json.loads(Path(args.scenario).read_text(encoding="utf-8")))
    library = ModuleLibraryProvider(args.library)
    agent = DeploymentAgent(library, poc_mode=not args.no_poc_mode)

    try:
        written = agent.deploy(scenario, args.out)
    except DeploymentError as exc:
        print(f"deployment error: {exc}", file=sys.stderr)
        return 2
    manifest_path = written["manifest"]

    deployer = LocalComposeDeployer(library, workdir=args.workdir)

    if args.down:
        print(f"Tearing down local compose stacks for {scenario.scenario_id} ...")
        try:
            code = deployer.down(manifest_path)
        except LocalComposeError as exc:
            print(f"teardown error: {exc}", file=sys.stderr)
            return 4
        print("Teardown complete." if code == 0 else f"Teardown finished with exit {code}.")
        return 0

    print("Wrote deployment artifacts:")
    for name, path in sorted(written.items()):
        print(f"  {name}: {path}")

    print("\nBringing Vulhub services up locally (docker compose up) ...")
    try:
        result = deployer.up(manifest_path)
    except LocalComposeError as exc:
        print(f"local deploy error: {exc}", file=sys.stderr)
        return 4

    if not result.outcomes:
        print("  (no vulhub modules in this scenario — nothing to run locally)")
    for outcome in result.outcomes:
        print("  " + outcome.render())

    if not args.evaluate:
        print(f"\nManifest ready for the Evaluation Agent: {manifest_path}")
        if result.outcomes and not result.ok:
            print("Some services did not come up; evaluation would report them unreachable.",
                  file=sys.stderr)
            return 4
        print("Re-run with --evaluate to validate the attack chain, or --down to tear it down.")
        return 0

    if result.outcomes and not result.ok:
        print("\nSome services did not come up; evaluating anyway (they will report unreachable).",
              file=sys.stderr)

    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    evaluator = EvaluationAgent(
        library,
        NmapProbe(),
        SubprocessExploitRunner(cwd=args.exploit_cwd),
        max_attempts=args.max_attempts,
    )
    validation = evaluator.evaluate(scenario, manifest)

    print(f"\n=== Evaluation: {scenario.scenario_id} ===")
    print(f"status: {validation.status}   stack: {validation.deployed_stack}")
    print("\nevidence:")
    for line in validation.evidence:
        print(f"  {line}")
    if validation.feedback:
        print("\nfeedback (routed back to the Creation Agent on FAIL):")
        for line in validation.feedback:
            print(f"  - {line}")

    print(f"\nRESULT: {'PASS' if validation.status == 'valid' else 'FAIL'}")
    print(f"(tear the local containers down with: python -m pipeline.run_local "
          f"--scenario {args.scenario} --down)")
    return 0 if validation.status == "valid" else 1


if __name__ == "__main__":
    raise SystemExit(main())
