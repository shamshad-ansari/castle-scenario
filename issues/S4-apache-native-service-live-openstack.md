# S4 — Apache `native_service` proven live on OpenStack (Ansible-over-SSH delivery + teardown invariant)

Type: AFK

> **Read [`PORT_REFERENCE.md`](PORT_REFERENCE.md) first** (§2 for `openstack.py`, §5 inventory). Live
> path wraps `personal/shamshad-dev:pipeline/deploy/openstack.py::deploy_to_openstack` (castle-vm).

## Parent

Native-vulnerability pivot, Option B:
[ADR 0013](../docs/adr/0013-native-vulns-deploy-via-ansible-roles-not-cloud-init.md) §3–§5.

## What to build

Take the native Apache foothold from the local loop (S2) to the live kw OpenStack range.

> **Re-scoped from the original.** The original S4 built a **publish → boot-fetch** artifact
> delivery step (the prebuilt debs lived on the pipeline host, too big to inline in `user_data`, not
> fetchable by the VM). Under Option B there are no prebuilt artifacts to deliver: the role builds on
> the target, and **delivery is just Ansible running over SSH** to the deployed host. That step is
> deleted. What still only bites on the live path is the teardown invariant and the
> stack-up → provision sequencing.

- **Delivery = Ansible-over-SSH.** After the stack is up and the hosts are reachable, the deploy
  backend runs `ansible-playbook deploy_native/site.yml` (limited to the placed host/role) against
  the live VM using the deployed SSH credentials. No per-deploy HTTP endpoint, no object store, no
  boot-fetch. Requires the hosts reachable first (reuse castle-vm's wait-for-hosts) — the one live
  sequencing cost of Option B versus cloud-init's plant-at-boot.
- **Teardown-between-runs invariant.** A natively-compromised VM has no container to reset. The live
  path must never redeploy a native-module scenario onto an existing stack — it tears down and
  CREATEs fresh. Enforce this, do not merely document it.

The manifest, Evaluation Agent, and pivot router are unchanged: a native service presents host:port
exactly like a vulhub service.

## Acceptance criteria

- [ ] On a fresh live deploy, the native Apache module is reachable over its floating IP and the curl
      exploit passes (reachability PASS + `success_signal` observed), matching the local-loop result.
- [ ] The role is applied to the live VM by Ansible-over-SSH after the stack is up; the run does not
      depend on any prebuilt-artifact publish/boot-fetch step.
- [ ] Attempting to deploy a native-module scenario onto an existing stack is refused (or forces a
      teardown + fresh CREATE); the invariant is enforced by the live path.
- [ ] The Evaluation Agent code is unchanged versus any vulhub live path (transport-agnostic manifest
      confirmed).

## Blocked by

- S2 — Apache role as `native_service`, proven on the local backend.
- S3 — role build confirmed on the range OS/arch.
