"""CLI for the Deployment Agent (Stage 2) and the optional live OpenStack deploy.

Translate a scenario JSON into the artifacts ``castle-vm`` consumes (Heat template,
``gradle.properties``, per-module deploy artifacts, deployment manifest), and — with
``--live`` — drive ``castle-vm/configure-vms.py`` to actually create the stack and capture
floating IPs into the manifest the Evaluation Agent reads.

Examples:
    # Offline: write the deployment artifacts only (no OpenStack).
    python -m pipeline.run_deploy --scenario pipeline/examples/scenario_apache_to_domain_admin.json \\
      --out tmp/deploy

    # Live: also deploy to OpenStack (source an openrc first so OS_* is in the environment).
    source ../openstack-rc/kw-test-openrc.sh
    python -m pipeline.run_deploy --scenario scenario.json --out tmp/deploy --live

The live path needs no Claude / API key — only a sourced openrc and a reachable tenant.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from pipeline.deploy import DeploymentAgent, DeploymentError, deploy_to_openstack
from pipeline.deploy.openstack import DEFAULT_CASTLE_VM, LiveDeployError
from pipeline.deploy.seeding import DEFAULT_KEY_PATH, DEFAULT_USER, SeedError, ServiceSeeder
from pipeline.modules import ModuleLibraryProvider
from pipeline.schema.models import Scenario


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Deploy a scenario's artifacts (offline or live).")
    p.add_argument("--scenario", required=True, help="Path to a scenario JSON file.")
    p.add_argument("--out", default="tmp/deploy", help="Output directory for artifacts.")
    p.add_argument("--library", default=None, help="Module library JSONL (default: bundled seed).")
    p.add_argument(
        "--live",
        action="store_true",
        help="Deploy to OpenStack via castle-vm/configure-vms.py (needs a sourced openrc).",
    )
    p.add_argument(
        "--castle-vm",
        default=str(DEFAULT_CASTLE_VM),
        help="Path to the castle-vm checkout (default: sibling ../castle-vm).",
    )
    p.add_argument(
        "--no-provision",
        action="store_true",
        help="With --live, run only :Deploy:build (skip role-based provisioning).",
    )
    p.add_argument(
        "--project-name",
        default=None,
        help="OpenStack project passed to castle-vm (--project-name). Must end in a digit "
        "(1-254): castle-vm derives the subnet network number from it. Defaults to OS_PROJECT_NAME.",
    )
    p.add_argument("--no-poc-mode", action="store_true", help="Allow image_version deploy methods.")
    p.add_argument(
        "--seed",
        action="store_true",
        help="With --live, also run the post-deploy SSH seeder after the stack is up. The vulhub "
        "services are already planted by cloud-init (each host's user_data runs `docker compose "
        "up` at boot), so this is only for manual debug or as a fallback — it re-plants the same "
        "services over SSH. Off by default so the two mechanisms never double-plant a port.",
    )
    p.add_argument(
        "--ssh-key",
        default=DEFAULT_KEY_PATH,
        help=f"SSH identity for the --seed fallback seeder (default: {DEFAULT_KEY_PATH}).",
    )
    p.add_argument(
        "--ssh-user",
        default=DEFAULT_USER,
        help=f"SSH user on the deployed hosts for the --seed fallback (default: {DEFAULT_USER}).",
    )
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

    print("Wrote deployment artifacts:")
    for name, path in sorted(written.items()):
        print(f"  {name}: {path}")

    if not args.live:
        print("\nOffline run complete (no OpenStack calls). Re-run with --live to deploy.")
        return 0

    manifest_path = written["manifest"]
    # The vulhub services are planted by cloud-init (each host's user_data runs `docker compose up`
    # at boot), so a failure confined to castle-vm's role-based provisioning — notably its docker
    # role, which cloud-init supersedes — must not abort a stack that built fine. A true Heat
    # stack-build failure still raises.
    print(f"\nDeploying to OpenStack via castle-vm ({args.castle_vm}) ...")
    try:
        result = deploy_to_openstack(
            manifest_path,
            args.castle_vm,
            provision=not args.no_provision,
            provision_optional=True,
            project_name=args.project_name,
        )
    except LiveDeployError as exc:
        print(f"live deploy failed: {exc}", file=sys.stderr)
        return 3

    print(f"configure-vms.py exited {result.returncode}.")
    if result.provision_failed:
        print(
            "\nWARNING: castle-vm role-based provisioning failed, but the stack built and the "
            "VMs are up — the vulhub services come up via cloud-init regardless. Provisioning "
            f"error:\n{result.provision_error}",
            file=sys.stderr,
        )
    print("Floating IPs captured into the manifest:")
    for host, ip in sorted(result.floating_ips.items()):
        print(f"  {host}: {ip or '(none found)'}")

    if not args.seed:
        print(
            "\nVulhub services are planted by cloud-init at boot (per-host user_data). cloud-init "
            "may still be finishing when this returns; the Evaluation Agent's readiness gate and "
            "bounded retry absorb the lag."
        )
        print(f"Manifest ready for the Evaluation Agent: {manifest_path}")
        return 0

    # --seed: manual debug / fallback. Re-plant the same services over SSH (e.g. to repair a host
    # whose cloud-init failed) without a full redeploy.
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    print("\nRe-planting vulhub services over SSH (--seed fallback) ...")
    try:
        seed = ServiceSeeder(
            library, key_path=args.ssh_key, user=args.ssh_user
        ).seed(manifest)
    except SeedError as exc:
        print(f"service seeding failed: {exc}", file=sys.stderr)
        return 4

    if not seed.outcomes:
        print("  (no vulhub modules to seed)")
    for outcome in seed.outcomes:
        print("  " + outcome.render())

    print(f"\nManifest ready for the Evaluation Agent: {manifest_path}")
    if seed.outcomes and not seed.ok:
        print("Some services did not come up; the evaluation will report them unreachable.",
              file=sys.stderr)
        return 4
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
