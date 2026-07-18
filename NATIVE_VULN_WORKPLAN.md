# Native Vulnerability Integration — Work Plan & Merge Coordination

**Goal:** convert Vulhub Docker-container vulnerabilities into **native VM vulnerabilities**
(no Docker), integrated through CASTLE, so a scenario can deploy VMs that come up already
vulnerable — with exploitation landing on the **real host** (enabling realistic privesc /
lateral movement). Proof-of-concept is done: Apache 2.4.49 (CVE-2021-41773) installed natively
via an Ansible role — see `deploy_native/roles/apache_cve_2021_41773/`.

This document exists so the parallel workstreams **merge cleanly**. The rule: freeze the interfaces
first, then give each person **disjoint files** behind those frozen contracts.

## Base of work

**`main` is the working base** — it now contains the merged LLM-attacker branch (the native-vuln
proof-of-concept `deploy_native/`, the LLM exploit runner `pipeline/attacker/`, the multi-vuln lab,
and the results/reports). **We are not building on `shamshad-dev`'s code.** Everyone branches off
`main` and merges back to `main`.

*(Prior native-vuln exploration exists on `shamshad-dev` as reference reading only — its ADRs
describe the same idea — but none of that branch's code is a dependency here.)*

The **template** for a native vuln is `deploy_native/roles/apache_cve_2021_41773/`: read a Vulhub
`Dockerfile` → its base version + config edits → translate to a native install (Ansible role).

## People, branches, and workstreams

| WS | Owner | Task |
|---|---|---|
| **WS1** | **Shamshad** | Convert 20 Vulhub containers → **native VM vulns** |
| **WS2** | **Ryan / Aryan** | Design + build the CASTLE **"vulnerability" role / deploy-method** (fresh) |
| **WS3** | **Sangam** | A **manual scenario with 2 different native vulns** |
| **Float** | **Wasi** | Integration / contracts / fills gaps + reconciles merges |

Each person cuts a fresh branch off `main`. This doc's whole job is to keep each person's edits in
**disjoint files** so the branches merge back to `main` without conflicts.

## Workstreams in detail

### WS1 — 20 native vuln recipes  ·  Shamshad
- **Method:** for each of 20 Vulhub entries, read its `Dockerfile` → base version + config edits →
  translate to a native install (Ansible role), modeled on `deploy_native/roles/apache_cve_2021_41773/`.
- **Owns (creates):** `deploy_native/roles/<vuln>/…` — **one new directory per vuln, no shared
  files** → zero collisions between the 20, and none with WS2/WS3.
- **Conforms to:** contract **C1** (recipe format) and the **C2** "vulnerability" deploy-method WS2 defines.
- **Deliverable:** 20 native vulns, each proven to install + be exploitable (ground-truth check).

### WS2 — CASTLE "vulnerability" role / deploy-method  ·  Ryan / Aryan
- Design + build the scenario-facing way to **request a native vulnerability on a host**: a new
  "vulnerability" role / `deploy_method` type in the pipeline schema, plus the deploy-side executor
  that runs a WS1 recipe on the target VM (via cloud-init / Ansible).
- **Owns (creates/modifies):** the schema + registration/dispatch code — `pipeline/schema/models.py`,
  the role/executor registry, `pipeline/deploy/*`. This is the **high-traffic shared area — single
  owner = WS2.**
- **Deliverable:** the frozen **C2** contract WS1 recipes plug into and WS3 scenarios reference,
  including how (or whether) two vulns chain (e.g. a simple `grants`/`requires` capability token, or
  just ordered hosts — WS2's call, documented in C2).

### WS3 — Manual 2-vuln scenario  ·  Sangam
- Hand-author a scenario with **two different native vulnerabilities** (e.g. an initial-foothold
  vuln + a second/privesc vuln), validating end-to-end.
- **Owns (creates):** a new scenario file — `pipeline/examples/<scenario_name>.json`.
- **Consumes:** C1 recipes + the C2 role.
- **Deliverable:** one runnable 2-vuln scenario + its expected attack path.

### Float — Wasi
- Owns the **contracts** (C1/C2 sign-off), reconciles merges, and fills whatever gap is blocking
  (e.g. the privesc "second vuln" WS3 needs, or the deploy/eval glue). Works in new files or via WS2
  requests — never edits another WS's owned files directly.

## Frozen contracts (Phase 0 — freeze BEFORE anyone forks off)

- **C1 — Native recipe format.** What a WS1 role/recipe looks like: install steps, the exposed
  service/port (or the applied misconfig), and a ground-truth exploit + success signal. Modeled on
  the Apache role in `deploy_native/`.
- **C2 — The "vulnerability" deploy-method / role schema.** The new `deploy_method` type + fields,
  how a scenario references a vuln on a host, and the chaining rule. **Ryan (WS2) owns; frozen before
  WS1/WS3 depend on it.**
- **Golden example:** the Apache role (`deploy_native/`) + one 1-vuln scenario = the reference every
  workstream builds against.

## File-ownership map (disjoint = no merge conflicts)

| WS | Creates (owned, collision-free) | Modifies (shared → route through WS2) |
|---|---|---|
| WS1 (Shamshad) | `deploy_native/roles/<vuln>/*` (20 new dirs) | *(none shared)* |
| WS2 (Ryan) | role/executor registry | `pipeline/schema/models.py`, `pipeline/deploy/*`, `requirements.txt` |
| WS3 (Sangam) | `pipeline/examples/<scenario>.json` (new) | *(none shared)* |
| Float (Wasi) | *(own new files)* | *(coordinate only if touching the schema)* |

**Golden rule:** the only high-traffic shared files (`schema/models.py`, `deploy/*`,
`requirements.txt`) are **owned solely by WS2 (Ryan)**. WS1/WS3/Wasi never edit them directly — they
open a request to Ryan. Everything else lives in each person's own new files/dirs.

## Integration / merge order

1. **Phase 0 (serial, short):** Ryan (WS2) freezes C1 + C2 and lands the schema/registry skeleton
   (stubs OK) on `main`. Team sign-off on the contracts.
2. **Parallel:** Shamshad (20 roles), Sangam (scenario), Wasi (glue) build against the frozen C1/C2 —
   disjoint files, so they merge independently and in any order.
3. **WS2 merges first** on any contract change (rare, batched); everyone else rebases on `main`.
4. Each vuln/scenario merges as it's individually proven (deploy + exploit verified).
