# S1 — Port the deploy spine + native schema + an Ansible-runner deploy backend

Type: AFK

> **Read [`PORT_REFERENCE.md`](PORT_REFERENCE.md) first** — it has the exact source files, class
> shapes, model mapping, and backend spec this slice implements. Section refs below (§0–§7) point
> into it.

## Parent

Native-vulnerability pivot, Option B:
[ADR 0013](../docs/adr/0013-native-vulns-deploy-via-ansible-roles-not-cloud-init.md). Retains the
schema + registry seam of the retired `shamshad-dev` ADR 0002; replaces its cloud-init executor.

## What to build

The enabling spine for native vulnerabilities on **this** branch, with **no new vulnerability**.
Unlike the original slice, the spine it extends is not here yet — it lives on
`personal/shamshad-dev`. So this slice has three parts.

1. **Port the deploy-pipeline spine from `personal/shamshad-dev`.** Bring over the minimum needed to
   deploy a scenario deterministically: `DeployMethod` / `ModuleRecord` (or their equivalents
   reconciled with this branch's `pipeline/schema/models.py`), the `DeploymentAgent` translator, the
   deployment manifest, and a module library. Reconcile with this branch's existing scenario model
   (`Vulnerability` / `Asset` / `Service` / `Exploit` / `Topology`) rather than replacing it — decide
   per type whether to adopt shamshad-dev's or map onto the existing one, and record the mapping.
   Leave the vulhub cloud-init/local/seeding backends out unless a downstream slice needs them; they
   are not the Option B mechanism.

2. **Extend `DeployMethod.kind` with the two native sibling values** — `native_service` and
   `native_config` — alongside `vulhub` / `castle_role` / `image_version`. Add a validator. Under
   Option B a native module's recipe is its **Ansible role**, so `deploy_method.ref` names the role
   (e.g. `apache_cve_2021_41773`); the `native_service` module must expose a **port** (the manifest
   and the network-service runnable profile need it). The `artifacts` / `setup` / `service` recipe
   data fields from the original design are **not** carried as authored-per-module data — the role
   encodes them.

3. **Add a per-kind builder registry with an Ansible-runner backend.** Dispatch goes through a single
   `{kind: builder}` registry (the seam later native kinds plug into), not inline `kind == "..."`
   checks. Register a **native builder that runs `ansible-playbook` against
   `deploy_native/site.yml`** limited to the placed role and host, driven by an **inventory generated
   from the topology + manifest** (host → SSH address/user/key). For this slice, standing up the
   registry + the Ansible runner + inventory generation is the deliverable; a real vulnerability
   proves it in S2.

## Acceptance criteria

- [ ] The ported spine imports and runs on this branch: a scenario translates to a manifest, and this
      branch's existing tests (or their ported equivalents) pass.
- [ ] `DeployMethod.kind` accepts `native_service` / `native_config`; the validator rejects a native
      module that names no role (`ref`) or, for `native_service`, exposes no port.
- [ ] Deploy dispatch goes through the per-kind registry; the native builder invokes
      `ansible-playbook deploy_native/site.yml` with a topology-derived inventory limited to the
      placed host/role (verifiable against a mock runner, offline).
- [ ] The scenario→model reconciliation is documented (what was adopted from shamshad-dev vs. mapped
      onto this branch's model).

## Execution outline (maps to PORT_REFERENCE §)

1. `git fetch personal` and read the spine off `personal/shamshad-dev` (§0).
2. **Port the module layer** (§2): `pipeline/modules/{base,library,__init__}.py` +
   `seed/modules.jsonl`. Extend `DeployMethod.kind` with `native_service` / `native_config` and add
   the presence validator (§3.1–§3.3).
3. **Link the models** (§3.4): add `module_id: Optional[str]` to this branch's `Vulnerability` in
   `pipeline/schema/models.py`. Keep the existing `Exploit` block.
4. **Port the DeploymentAgent** (`pipeline/deploy/__init__.py`, §2). Its topology half
   (`to_heat_dict`, `Host`/`Topology`) is already compatible on this branch — no change there.
   **Replace** `_inject_cloud_init()` / `vulhub_user_data()` with the per-kind builder registry (§4).
5. **Write the Ansible-runner builder** (§4): `run_role_builder` invokes
   `ansible-playbook deploy_native/site.yml --limit <host>` for the placed role, behind an injectable
   `CommandRunner`. Decide `site.yml` selective-play vs role-gating (prefer a templated per-scenario
   play listing only placed roles).
6. **Inventory generator** (§5) from topology + manifest; reuse `seeding.py`'s `DEFAULT_USER` /
   `DEFAULT_KEY_PATH` and `deploy_native/inventory.ini.example`'s shape.
7. Reconcile/port the tests; document the model mapping (Strategy A) in the commit / a short note.

## Blocked by

None — can start immediately.

## Notes

This is the slice that changed most from the original: the original assumed the spine and four
`kind == "vulhub"` dispatch sites were already present to refactor. On this branch **none of the
spine exists** — no `DeployMethod`, no `ModuleRecord`, no module library, no `DeploymentAgent` (only
`pipeline/deploy/dockerfile_builder.py`). The work is porting the spine and adding the Ansible-runner
backend. Scope the port to the minimum that supports Option B; do not drag in the vulhub cloud-init
backends (`cloudinit.py` / `local.py`'s docker logic / `seeding.py`) unless a later slice needs them.
