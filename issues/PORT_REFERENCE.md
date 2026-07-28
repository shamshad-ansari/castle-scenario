# PORT_REFERENCE — concrete port surface for the native-deploy pivot (Option B)

**Read this first when picking up any of `issues/S1`–`S6` cold.** It captures everything needed to
execute the port without prior chat context. Governing decision:
[`../docs/adr/0013-native-vulns-deploy-via-ansible-roles-not-cloud-init.md`](../docs/adr/0013-native-vulns-deploy-via-ansible-roles-not-cloud-init.md)
(Accepted).

The one-line summary of the pivot: **native vulnerabilities deploy by running the existing
`deploy_native/` Ansible roles over SSH.** The deploy-pipeline *spine* that orchestrates this
(`DeployMethod` / `ModuleRecord` / `DeploymentAgent` / backends) is **not on this branch** — it must
be ported from `personal/shamshad-dev` and adapted so its executor runs Ansible instead of emitting
cloud-init boot scripts.

---

## 0. How to get the source

The pipeline spine lives on the personal remote, not on `origin`:

```
git remote -v          # personal  git@github.com:shamshad-ansari/castle-scenario.git
git fetch personal
git show personal/shamshad-dev:<path>          # read a file
git show personal/shamshad-dev:<path> > dest   # extract it
```

Relevant personal branches: `personal/shamshad-dev` (the deploy spine + cloud-init design),
`personal/pivot` (an older `deploy_native/` snapshot — this branch's roles are newer, prefer here).

---

## 1. The one divergence: this branch has no module-library layer

Both branches share the **topology half** verbatim — `Host`, `RoleAssignment`, `Route`, `Subnet`,
`Topology` in `pipeline/schema/models.py` are field-identical, and `pipeline/topology/catalog.py`
has `to_heat_dict(topology)` on both. So the topology/Heat side of the ported `DeploymentAgent`
drops in unchanged.

They diverge **only** at the vulnerability/module layer:

| | This branch (`roles`) | `personal/shamshad-dev` |
|---|---|---|
| Vuln model | `Vulnerability` = `id, asset_id, service, classification, cwe, cve, description, severity, corpus_ref, exploit(Exploit)` | `Vulnerability` references a library module by **`module_id`** |
| Module library | **none** | `ModuleRecord` in `pipeline/modules/base.py` + `ModuleLibraryProvider` in `library.py` + `seed/modules.jsonl` |
| Deploy method | **none** | `DeployMethod{kind, ref}` on `ModuleRecord.deploy_method` |
| Capability tokens | none (inline `Exploit.effect` prose) | `grants` / `requires` single tokens |
| Exploit spec | `Exploit{technique, mitre, preconditions, effect}` (descriptive) | `ground_truth_exploit` (runnable cmd template) + `success_signal` |
| Runnable gate | none | `ModuleRecord.runnable` + `rank_records(runnable_only=…)` |

So the port is not "extend an enum" — it **introduces the module-library layer** this branch lacks.

### Key shamshad-dev shapes (source of truth: `personal/shamshad-dev:pipeline/modules/base.py`)

```python
class DeployMethod(BaseModel):
    kind: Literal["vulhub", "castle_role", "image_version"]     # <-- extend here
    ref: str    # vulhub dir | role name | image tag

class ModuleRecord(BaseModel):
    module_id: str          # e.g. "native:apache:cve-2021-41773"
    service: str            # "http"
    port: int
    cwe / cve: Optional[str]
    deploy_method: DeployMethod
    ground_truth_exploit: str   # cmd template, {host}/{port} filled by evaluator
    success_signal: str
    grants: str; requires: str  # capability tokens
    keywords: List[str]
    runnable: bool = False
```

---

## 2. Files to port from `personal/shamshad-dev`

Bring over the **minimum** spine. Do **not** bring the vulhub cloud-init backends unless a later
slice needs them — they are the mechanism Option B replaces.

| Source file (`personal/shamshad-dev:`) | What it gives | Port action |
|---|---|---|
| `pipeline/modules/base.py` | `DeployMethod`, `ModuleRecord`, `ModuleProvider`, `rank_records` | Port; **extend `DeployMethod.kind`** (§3) |
| `pipeline/modules/library.py` | `ModuleLibraryProvider` (loads `modules.jsonl`) | Port as-is |
| `pipeline/modules/__init__.py` | exports | Port |
| `pipeline/modules/seed/modules.jsonl` | seed module rows | Port; add native rows in S2/S5 |
| `pipeline/deploy/__init__.py` | `DeploymentAgent`, `DeploymentPlan`, `ModuleArtifact`, manifest | Port; **replace cloud-init injection with registry dispatch** (§4) |
| `pipeline/deploy/openstack.py` | `deploy_to_openstack` (wraps castle-vm) | Port for S4 (live) |
| `pipeline/evaluate/{agent,runners,pivot}.py` | Evaluation Agent, `ExploitRunner`, pivot SSH router | Port for evaluate; **add on-foothold runner** in S5 (§6) |
| `pipeline/run_deploy.py`, `run_local.py`, `run_evaluate.py` | CLIs | Port/adapt |

**Do NOT port** (Option B replaces them): `pipeline/deploy/cloudinit.py`,
`pipeline/deploy/local.py` (its vulhub/`docker compose` logic — S2 writes a native local backend
instead), `pipeline/deploy/seeding.py` (SSH docker-compose seeder). Reference them for the
`kind == "vulhub"` dispatch sites and the `port_map` idea, then leave them out.

### What's already on this branch (do not re-port; reuse)

- `pipeline/schema/models.py` — `Scenario`, `Host`, `Topology`, `Asset`, `Service`, `Vulnerability`,
  `Exploit`, `AttackPath`. **Add** `module_id` to `Vulnerability` (§3).
- `pipeline/topology/catalog.py::to_heat_dict` — used by the ported `DeploymentAgent`.
- `pipeline/deploy/dockerfile_builder.py` — unrelated corpus→Dockerfile tool; leave it.
- `deploy_native/` — the 16 roles + `site.yml` + `inventory.ini.example`. **The deploy mechanism.**
- Note: a *different* Deployment Agent (`deployment.py`/`heat_writer.py`/`vuln_mapper.py`) exists on
  the `ryan-dev` branch (see `pipeline/deploy/__init__.py` docstring). We are **not** using it — ADR
  0013 follows the shamshad-dev spine + an Ansible runner. If a merge lands ryan-dev's agent, reconcile.

---

## 3. Model changes (Strategy A — recommended)

Give this branch the module-library layer and link vulnerabilities to it, matching how the ported
`DeploymentAgent` already resolves deploy methods (`vuln.module_id → library.get() → deploy_method`).

1. **`DeployMethod.kind`** → `Literal["vulhub", "castle_role", "image_version", "native_service", "native_config"]`.
2. **`ModuleRecord`** — no new required fields; for native modules, `deploy_method.ref` = the Ansible
   **role name** under `deploy_native/roles/` (e.g. `apache_cve_2021_41773`). `port` stays required
   for `native_service`, unused for `native_config`.
3. **Validator** on `DeployMethod`/`ModuleRecord`: `native_service` requires a role `ref` + a
   `port`; `native_config` requires a role `ref` and ignores `port`.
4. **`Vulnerability`** (this branch) → add `module_id: Optional[str]` linking to the library. The
   `DeploymentAgent` reads it; the descriptive `Exploit` block stays for the player-facing export.

> Strategy B (rejected in the issues but recorded here): skip the library, put `deploy_method` +
> `ground_truth_exploit` + `success_signal` inline on `Vulnerability`. Simpler, but loses the
> `runnable` gate + library retrieval the Scenario Creation Agent and S2/S5 rely on. Use A.

---

## 4. The Ansible-runner deploy backend (the core new code — S1)

Replaces shamshad-dev's cloud-init `user_data` injection. In the ported `DeploymentAgent`
(`pipeline/deploy/__init__.py`), the cloud-init path is `_inject_cloud_init()` +
`vulhub_user_data()`. Swap that for a **per-kind builder registry**:

```python
# registry seam — the one place deploy dispatch happens
DEPLOY_BUILDERS = {
    "vulhub":         <existing vulhub builder, if ported>,
    "native_service": run_role_builder,   # NEW — runs Ansible
    "native_config":  run_role_builder,   # NEW — same runner, no port
    # castle_role / image_version: no builder
}
```

`run_role_builder` does, for a placed (host, role):

1. **Generate an inventory** from the topology + manifest (§5).
2. Invoke, over SSH, limited to the placed host/role:
   ```
   ansible-playbook deploy_native/site.yml -i <generated-inventory> \
       --limit <host> [ -e "target_role=<role>" or a per-role play ]
   ```
   `deploy_native/site.yml` currently hardcodes `roles: [apache_cve_2021_41773, sudo_nopasswd_privesc]`
   on `hosts: targets`. For selective placement, either (a) template a per-scenario play that lists
   only the placed roles, or (b) add role-gating vars. Decide in S1; (a) is cleaner.
3. Treat the role's **deploy-time self-check / `verify.sh`** as the deploy preflight — a non-clean
   apply is a failed deploy, surfaced (parse the ansible PLAY RECAP for failed/unreachable, as
   `openstack.py::_unreachable_hosts` already does).

Keep it behind an injectable command runner (like `openstack.py`'s `CommandRunner`) so it's
unit-testable offline against a mock and only shells out live when given a real inventory.

---

## 5. Inventory generation from topology

The native analogue of cloud-init `user_data`. From `Scenario.topology.hosts` + the deployment
manifest (`hosts[name].floating_ip` / `internal_ip` / `pivot`):

- One inventory host per placed target: `ansible_host` = floating IP if present, else routed through
  the foothold/pivot (`ansible_ssh_common_args='-o ProxyJump=<foothold>'`).
- `ansible_user` + `ansible_ssh_private_key_file` from the deploy creds (shamshad-dev defaults live
  in `pipeline/deploy/seeding.py`: `DEFAULT_USER`, `DEFAULT_KEY_PATH` — reuse those constants).
- Group `[targets]` (matches `site.yml`'s `hosts: targets`).
- See `deploy_native/inventory.ini.example` and `inventory_lateral.ini.example` for the exact shape
  the roles expect.

---

## 6. Runnable gate + exploit exec (S2, S5)

- **Runnable gate** = `ModuleRecord.runnable` + `rank_records(..., runnable_only=True)` in
  `modules/base.py` (Scenario Creation Agent offers only runnable modules). Two profiles per ADR 0013 §5:
  - **network-service** (`vulhub`, `native_service`): exploit uses only `{host}/{port}`, a
    self-contained remote tool, a real `success_signal`. `native_service` preflight = "role applies +
    `verify.sh` passes" (NOT the retired artifact/arch check).
  - **local-privesc** (`native_config`): exploit runs on the foothold, tool may be local (`sudo`),
    success = observed local state change (`uid=0`). Not runnable until the on-foothold exec exists.
- **Exploit exec seam** (`personal/shamshad-dev:pipeline/evaluate/runners.py`): `ExploitRunner` ABC +
  `SubprocessExploitRunner`. For S5, add an **on-foothold runner** that executes the exploit as a
  remote command over the pivot SSH channel (`pipeline/evaluate/pivot.py` already opens it) instead
  of a local subprocess with `{host}/{port}` substituted.

---

## 7. Scope guardrails

- **Port the minimum spine.** Don't drag in the vulhub cloud-init/local/seeding backends unless a
  slice explicitly needs them. The roles are the mechanism.
- **The roles are the source of truth for the vuln.** A native module = a `modules.jsonl` row whose
  `deploy_method.ref` names an existing `deploy_native/roles/` role. Don't re-encode install/config
  as recipe data — the role already does it (build-from-source, config, systemd unit, self-check,
  `verify.sh`).
- **Don't renumber-import the shamshad-dev native ADRs** (0001–0004 there). This branch's ADR log is
  0001–0012 (role stencils) + 0013 (this pivot); 0013 supersedes their mechanism. Reference, don't copy.
- **Everything is uncommitted** on the `roles` branch. Commit per-slice with an ADR-style message.
