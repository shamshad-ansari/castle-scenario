# 0014. Port the deploy spine with the library link (Strategy A), a per-kind registry, and a generated per-scenario play

Date: 2026-07-27
Status: Accepted — implements [ADR 0013](0013-native-vulns-deploy-via-ansible-roles-not-cloud-init.md)
for issue [`S1`](../../issues/S1-native-deploy-method-schema-and-emitter-registry.md).

## Context

S1 ports the deploy-pipeline spine (`DeployMethod` / `ModuleRecord` / `DeploymentAgent` /
manifest) from `personal/shamshad-dev`, which does not exist on this branch, and swaps its
cloud-init executor for one that runs the `deploy_native/` Ansible roles over SSH (ADR 0013).
Two shapes had to be reconciled, and two mechanism choices made, none of which the ported code
settled on its own.

- **The vulnerability/module layer differs between branches.** `personal/shamshad-dev` links a
  placed `Vulnerability` to a library `ModuleRecord` by `module_id`; this branch's
  `Vulnerability` instead carries a descriptive `Exploit` block and no library. The topology
  half (`Host` / `Topology` / `to_heat_dict`) is field-identical on both and drops in unchanged.
- **Role selection.** `deploy_native/site.yml` hardcodes its role list on `hosts: targets`.
  Deploying only the role placed on a given host needs either a generated per-scenario play or
  role-gating vars added to `site.yml`.

## Decision

1. **Strategy A — adopt the module-library layer and link to it.** Port
   `pipeline/modules/{base,library,__init__}` and add `module_id: Optional[str]` to this
   branch's `Vulnerability` rather than inlining `deploy_method` on the vuln (Strategy B). The
   `DeploymentAgent` resolves `vuln.module_id → library.get() → deploy_method`; the descriptive
   `Exploit` block stays for the player-facing export. `module_id` is optional so existing
   purely-descriptive scenarios still validate and a vuln with no backing module is simply not
   deployed. The capability-token vocabulary and the vulhub `vulhub_catalog` from
   `shamshad-dev` are **not** ported — they are not part of the Option B mechanism.
2. **Extend `DeployMethod.kind`** with `native_service` / `native_config`. A validator rejects a
   native module that names no role (`ref`) and, for `native_service`, exposes no `port`; `port`
   became `Optional` (portless for `native_config`).
3. **Per-kind builder registry.** Deploy dispatch goes through a single `DEPLOY_BUILDERS`
   `{kind: builder}` map in `pipeline/deploy/native.py`, not inline `kind == "..."` checks. Both
   native kinds map to one `run_role_builder`; `castle_role` / `image_version` have no builder.
4. **Generated per-scenario play (option a), not role-gated `site.yml` (option b).** The native
   builder writes a scoped play listing only the placed role — a per-scenario derivative of
   `deploy_native/site.yml` — and runs `ansible-playbook <play> -i <inventory> --limit <host>`.
   This keeps the tracked `site.yml` and roles untouched and expresses "one placed (host, role)"
   directly, which plain `--limit` (host-only) cannot.
5. **Trimmed port.** The vulhub cloud-init / local / seeding backends and `openstack.py` are not
   ported in S1. The PLAY-RECAP failure parser `openstack.py` uses is inlined in `native.py` so
   S1 carries no dependency on the (later, S4) live backend. SSH deploy creds (`ubuntu` /
   `~/.ssh/castle-control.pem`) are redeclared in `native.py` rather than importing the unported
   `seeding.py`.

## Consequences

- The Scenario Creation Agent's `module_id` reference, the `runnable` gate, and library
  retrieval that S2/S5 rely on are all available; the deploy path is a single registry seam that
  later native kinds plug into.
- The native builder is unit-testable fully offline: an injected `CommandRunner` records the
  `ansible-playbook` invocation and returns a canned PLAY RECAP, so dispatch, host/role limiting,
  and inventory generation are all verified without Ansible, SSH, or OpenStack.
- The literal S1 phrasing "invokes `ansible-playbook deploy_native/site.yml`" is met in spirit,
  not verbatim: the invoked playbook is the generated scoped derivative of `site.yml`, because
  role-level selection is not expressible through `--limit`. The generated play carries a comment
  naming its `site.yml` origin.
- Not porting `openstack.py`/seeding leaves the live OpenStack delivery + teardown to S4, which
  is where the issue graph already scopes them.
