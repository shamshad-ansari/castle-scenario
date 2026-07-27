"""Batch lab: deploy each Vulhub vuln one at a time on the target VM, run the blind LLM
attacker against it, record success/steps, tag with MITRE CWE + ATT&CK.

Sequential by design (one container at a time) so it fits a small VM and reuses the port.
For each vuln:  ssh → resolve vulhub dir by CVE → docker compose up → autodetect port →
LLMExploitRunner(blind).run() → docker compose down → prune.

Usage:
    python -m pipeline.attacker.run_lab --host 10.101.1.49 \
        --key .secrets/task1-key.pem --out lab_results.json
    # subset:  --only CVE-2021-41773,CVE-2014-6271
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import List, Optional

from pipeline.attacker.llm_runner import LLMExploitRunner, Target

_TAX_KEYS = ("cve", "product", "category", "cwe", "cwe_name", "attack_technique", "attack_name")


def _ssh(host: str, key: str, user: str, cmd: str, timeout: int = 900):
    full = [
        "ssh", "-i", key, "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10",
        f"{user}@{host}", cmd,
    ]
    try:
        p = subprocess.run(full, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, "[ssh timeout]"


def _wait_port(host: str, port: int, tries: int = 45) -> bool:
    for _ in range(tries):
        try:
            with socket.create_connection((host, port), timeout=4):
                return True
        except OSError:
            time.sleep(3)
    return False


def _detect_port(ports_text: str) -> Optional[int]:
    # parse `docker ps` Ports like "0.0.0.0:8080->80/tcp, :::8080->80/tcp"
    m = re.search(r"0\.0\.0\.0:(\d+)->", ports_text)
    return int(m.group(1)) if m else None


def _meta(v: dict) -> dict:
    return {k: v.get(k) for k in _TAX_KEYS}


def run_one(v: dict, host: str, key: str, user: str, max_steps: int, with_hints: bool = False, with_recipe: bool = False, model: Optional[str] = None) -> dict:
    cve = v["cve"]
    print(f"\n{'='*66}\n{cve}  ·  {v['category']}  ·  {v['cwe']}\n{'='*66}", flush=True)

    # resolve the vulhub directory: explicit path from catalog, else search by CVE
    hint = v.get("vulhub_path")
    if hint:
        rc, out = _ssh(host, key, user, f"d=~/vulhub/{hint}; [ -d \"$d\" ] && echo \"$d\"")
    else:
        rc, out = _ssh(host, key, user, f"find ~/vulhub -maxdepth 3 -type d -iname '*{cve}*' | head -1")
    vdir = out.strip().splitlines()[0].strip() if out.strip() else ""
    if not vdir:
        print(f"  [skip] no vulhub directory for {cve}")
        return {**_meta(v), "deployed": False, "reason": "no vulhub dir", "success": None, "steps": None}

    print(f"  dir: {vdir}  — docker compose up …")
    _ssh(host, key, user, f"cd '{vdir}' && (sudo docker compose up -d 2>&1 || sudo docker-compose up -d 2>&1) | tail -2", timeout=1200)
    time.sleep(4)

    # autodetect published port
    rc, ports = _ssh(host, key, user, "sudo docker ps --format '{{.Ports}}' | head -1")
    port = _detect_port(ports)
    if not port:
        print(f"  [skip] no published port (ports='{ports.strip()}')")
        _ssh(host, key, user, f"cd '{vdir}' && (sudo docker compose down -v 2>&1 || true) | tail -1; sudo docker image prune -af >/dev/null 2>&1")
        return {**_meta(v), "deployed": False, "reason": "no port", "success": None, "steps": None}

    if not _wait_port(host, port):
        print(f"  [skip] port {port} never opened")
        _ssh(host, key, user, f"cd '{vdir}' && (sudo docker compose down -v 2>&1 || true) | tail -1; sudo docker image prune -af >/dev/null 2>&1")
        return {**_meta(v), "deployed": False, "reason": "port timeout", "port": port, "success": None, "steps": None}

    give_ident = with_hints or with_recipe
    mode = "recipe (CVE+desc+recipe)" if with_recipe else ("hinted (CVE+desc)" if with_hints else "blind")
    print(f"  up on :{port} — running {mode} attacker …")
    cve_hint = v.get("cve") if give_ident and str(v.get("cve", "")).startswith("CVE-") else None
    desc_hint = v.get("description") if give_ident else None
    recipe_hint = v.get("recipe") if with_recipe else None
    target = Target(base_url=f"http://{host}:{port}", proof_signals=v["proof_signals"],
                    cve=cve_hint, description=desc_hint, recipe=recipe_hint)
    try:
        runner = (
            LLMExploitRunner(target, max_steps=max_steps, model=model)
            if model is not None
            else LLMExploitRunner(target, max_steps=max_steps)
        )
        res = runner.run()
        status = "SUCCESS" if res.success else "FAIL"
        print(f"  → {status} in {res.steps} steps" + (f"  signal={res.matched_signal!r}" if res.success else ""))
        row = {**_meta(v), "deployed": True, "port": port, "success": res.success,
               "steps": res.steps, "matched_signal": res.matched_signal}
    except Exception as exc:  # noqa: BLE001
        print(f"  [error] attacker crashed: {exc}")
        row = {**_meta(v), "deployed": True, "port": port, "success": None, "steps": None, "reason": f"error: {exc}"}

    # teardown + reclaim disk
    _ssh(host, key, user, f"cd '{vdir}' && (sudo docker compose down -v 2>&1 || sudo docker-compose down -v 2>&1 || true) | tail -1; sudo docker image prune -af >/dev/null 2>&1", timeout=300)
    return row


def summarize(results: List[dict]) -> None:
    print(f"\n\n{'#'*66}\n#  RESULTS — grouped by MITRE CWE weakness class\n{'#'*66}")
    by_cwe: dict = {}
    for r in results:
        by_cwe.setdefault(f"{r['cwe']} · {r['category']}", []).append(r)
    for cwe, rows in sorted(by_cwe.items()):
        print(f"\n▸ {cwe}")
        for r in rows:
            if r.get("success") is True:
                mark = f"EXPLOITED in {r['steps']} steps"
            elif r.get("success") is False:
                mark = "not exploited (budget)"
            else:
                mark = f"not tested ({r.get('reason','?')})"
            print(f"    {r['cve']:<18} {r['product']:<32} {mark}")
    ok = sum(1 for r in results if r.get("success") is True)
    dep = sum(1 for r in results if r.get("deployed"))
    print(f"\nExploited {ok}/{dep} deployed  ·  {len(results)} attempted  ·  all ATT&CK T1190 (Exploit Public-Facing Application)")


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Batch LLM-attacker lab over Vulhub vulns.")
    ap.add_argument("--host", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--user", default="ubuntu")
    ap.add_argument("--catalog", default="pipeline/attacker/vuln_lab.json")
    ap.add_argument("--max-steps", type=int, default=15)
    ap.add_argument(
        "--provider", choices=["anthropic", "bedrock"], default="anthropic",
        help="LLM backend: direct Anthropic API (default) or AWS Bedrock.",
    )
    ap.add_argument(
        "--model", default=None,
        help="Model id override. Defaults to us.anthropic.claude-opus-4-8 for bedrock, "
        "else the runner's built-in default.",
    )
    ap.add_argument("--only", default=None, help="comma-separated CVEs to run a subset")
    ap.add_argument("--with-hints", action="store_true", help="give the agent the CVE id + one-line description (no recipe)")
    ap.add_argument("--with-recipe", action="store_true", help="give the agent CVE + description + technique-level recipe")
    ap.add_argument("--out", default="lab_results.json")
    args = ap.parse_args(argv)

    if args.provider == "bedrock":
        os.environ["ATTACKER_PROVIDER"] = "bedrock"
    model = args.model
    if model is None and args.provider == "bedrock":
        model = "us.anthropic.claude-opus-4-8"

    vulns = json.loads(Path(args.catalog).read_text())
    if args.only:
        sel = {s.strip() for s in args.only.split(",")}
        vulns = [v for v in vulns if v["cve"] in sel]

    results = []
    for v in vulns:
        results.append(run_one(v, args.host, args.key, args.user, args.max_steps, args.with_hints, args.with_recipe, model=model))
        Path(args.out).write_text(json.dumps(results, indent=2))  # checkpoint after each

    summarize(results)
    print(f"\nresults → {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
