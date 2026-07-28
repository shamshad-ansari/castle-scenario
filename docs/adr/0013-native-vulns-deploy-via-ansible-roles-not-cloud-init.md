# 0013. Native vulnerabilities deploy by running the existing Ansible roles, not cloud-init recipes (amends shamshad-dev ADRs 0001–0003)

Date: 2026-07-27
Status: Accepted — amends the retired `shamshad-dev` native ADRs 0001 and 0003 (deploy
mechanism) and re-scopes their design and the `issues/S1–S6` tracer slices. Retains
`shamshad-dev` ADR 0002's executor/registry seam and ADR 0004's validation model.

## Context

The Docker→VM pivot was designed on the retired `shamshad-dev` branch across four ADRs
(0001–0004 there — a different log from this branch's 0001–0012) and broken into six tracer
slices under [`../../issues/`](../../issues/) (S1–S6). That design picked **ADR-0001 Option A**:
plant a native vulnerability by having each VM's cloud-init `user_data` boot script `dpkg -i` a
pinned, prebuilt `.deb` and start a systemd unit. `shamshad-dev` ADR-0002 formalised it as a
`deploy_method.kind` enum extension (`native_service` / `native_config`) driven by an
**executor + declarative recipe** (`artifacts` / `setup` / `service` data fields) dispatched
through a per-kind builder registry in `pipeline/deploy/cloudinit.py`; ADR-0003 committed to
reusing castle-vm's prebuilt debs in place and a live **publish → boot-fetch** delivery step;
ADR-0004 set the teardown-between-runs invariant and the two runnable profiles.

That design never landed as written. What actually shipped on this branch is a **different,
more mature deploy mechanism**: 16 full **Ansible roles** under
[`deploy_native/roles/`](../../deploy_native/roles/), run via
[`deploy_native/site.yml`](../../deploy_native/site.yml) against an SSH inventory. Each role
builds the vulnerable software from pinned source *on the target*, templates the exact
vulnerable config, installs a systemd unit, runs a **deploy-time self-check**, and ships a
`verify.sh`. Their conventions are their own ADR log (this branch's 0001–0012). Meanwhile the
cloud-init backends the S1–S6 design operates on (`pipeline/deploy/cloudinit.py`, `local.py`,
`seeding.py`) are **not present on this branch** — `pipeline/deploy/` here holds only
`dockerfile_builder.py`. Concretely: S1's instruction to "replace the four hard-coded
`kind == "vulhub"` dispatch sites" has no sites to replace here, and the issues reference ADR
numbers from the `shamshad-dev` layout that do not resolve against this branch's ADRs.

So the deploy pipeline (fetched from `personal/shamshad-dev`, the `pipeline/deploy/*` + `run_deploy.py`
+ `run_local.py` set) and the native-vuln work have diverged on the one question that matters:
**how does a native vulnerability get onto a VM — a cloud-init recipe, or an Ansible role?** The
recipe path is what the ADRs decided; the role path is what exists and is proven.

## Decision

**Reconcile toward the roles (Option B): the deploy pipeline drives the existing Ansible roles;
the cloud-init recipe mechanism is retired before it is built.**

1. **Keep the schema and registry seam (`shamshad-dev` ADR-0002), change what the executor
   does.** `deploy_method.kind` still gains `native_service` and `native_config`, and dispatch
   still goes through a single per-kind registry rather than inline `kind == "vulhub"` checks.
   But the registered native builders no longer emit a cloud-init boot script — they run
   **`ansible-playbook` against `deploy_native/site.yml`** with the placed role, targeting the
   host over SSH. The registry is the seam; only the builder body changes from "emit `user_data`"
   to "run the role."

2. **A native module's `deploy_method.ref` is the Ansible role name.** For `native_service`,
   `ref` names the role (e.g. `apache_cve_2021_41773`); the role *is* the recipe and the
   executor. The `artifacts` / `setup` / `service` recipe fields from `shamshad-dev` ADR-0002
   are **subsumed by the role** and not authored per-module as data — the role already encodes
   provenance, install, config, and service start. The one field still worth surfacing at the
   module level is the **port** (the manifest and the runnable network-service profile need it);
   it stays on the module, not inside the recipe blob.

3. **Provenance and delivery collapse into the role (amends `shamshad-dev` ADR-0003).** The role
   builds the vulnerable software **from pinned source on the target over SSH**, so:
   - There is **no publish → boot-fetch step** and no per-deploy artifact endpoint. Ansible
     copies/fetches what it needs to the target as ordinary tasks.
   - The **`{arch}` / amd64-vs-arm64 prebuilt-deb problem largely disappears** — compiling on the
     target produces target-arch binaries. This makes the `shamshad-dev` S3 slice (rebuild amd64
     Apache debs, arch-explicit ref resolution) **mostly unnecessary**; what remains is the plain
     requirement that the role's build succeeds on the range's OS/arch, which its deploy-time
     self-check already proves.

4. **Inventory is generated from the topology.** The Deployment Agent emits an Ansible inventory
   (host → SSH address/user/key) from the scenario topology and the deploy manifest, and invokes
   `site.yml` limited to the placed hosts/roles. This is the native analogue of what the vulhub
   path did with cloud-init `user_data`, and it reuses the pivot/SSH facts the manifest already
   carries.

5. **The validation model (`shamshad-dev` ADR-0004) is retained, with one substitution.** The
   teardown-between-runs invariant still holds (a native process has no container to reset;
   scenarios with native modules CREATE fresh, never redeploy onto an existing stack). The two
   runnable profiles still apply — network-service (`vulhub`, `native_service`: `{host}/{port}` +
   self-contained remote tool + `success_signal`) and local-privesc (`native_config`: on-foothold
   exec, observed local state change). The evaluator still gains on-foothold exec over the pivot
   SSH channel for `native_config`. **The only change: the `native_service` deploy preflight is no
   longer "artifacts resolve for the target arch" but "the role applies cleanly and its
   deploy-time self-check / `verify.sh` passes"** — a check the roles already implement.

6. **`native_config` is also role-driven.** The sudo-NOPASSWD privesc already exists as the
   `sudo_nopasswd_privesc` role, so `native_config` dispatches to a role the same way
   `native_service` does. The `native_service` / `native_config` split therefore survives as an
   **evaluation-side distinction** (port + remote exploit vs. no port + on-foothold exploit), not
   as two different deploy transports.

## Consequences

- **The 16 proven roles become the deploy mechanism, not discarded reference.** The mature,
  self-verifying asset on this branch is what runs; nothing is rebuilt as cloud-init recipes.
  This is the "transition to a VM-based approach" the pivot was reaching for, taken to its
  natural mechanism.
- **`issues/S1–S6` must be re-scoped against this branch, not executed verbatim.** In particular:
  S1 keeps the schema + registry but its "four dispatch sites" premise is void (those files aren't
  here — a deploy backend that runs Ansible has to be added, not refactored); S2's local loop must
  run the role in a throwaway VM/container stand-in rather than a cloud-init boot script; **S3
  drops to near-nothing** (build-on-target removes the arch/deb problem); S4's publish→boot-fetch
  requirement is deleted (delivery is Ansible-over-SSH); S5 and S6 are largely unchanged (they were
  always about evaluation plumbing and chain validity, which this ADR retains). A follow-up will
  rewrite the slice set.
- **Trades boot-time planting for SSH provisioning time.** Cloud-init planted the vuln during the
  VM's own boot with no external orchestration; Ansible-over-SSH needs the hosts reachable first
  and a provisioning pass after (the wait-for-hosts + role run castle-vm already does for its own
  roles). Slower to plant, but it reuses a path castle-vm already runs and gives per-task failure
  diagnostics the boot script never had.
- **Couples deploy to `ansible` on the pipeline host and SSH reachability of targets.** The vulhub
  cloud-init path needed neither. This is acceptable: the roles are Ansible already, and the live
  path already shells out to castle-vm's Ansible-based provisioning.
- **The manifest, Evaluation Agent, and pivot router stay transport-agnostic and unchanged** —
  a native service presents `host:port` exactly as a vulhub service did (`shamshad-dev` ADR-0004's
  "no change" holds under Option B too).
- **The Docker/vulhub path is untouched and kept** for any module not expressed as a role;
  `deploy_method.kind` growing past one non-`castle_role` value remains expected, not a smell.
- **This ADR reverses a settled pivot decision** — the `shamshad-dev` ADRs 0001/0003 chose
  cloud-init deliberately. Reversing that mechanism (while keeping their schema and validation) is
  exactly the kind of decision the ADR log exists to record; it is Accepted here as the governing
  decision for the native-vulnerability deploy work on this branch, and the `issues/S1–S6` slices
  implement it. The concrete port surface it calls for is specified in
  [`../../issues/PORT_REFERENCE.md`](../../issues/PORT_REFERENCE.md).
