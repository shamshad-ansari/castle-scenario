# S5 — sudo-NOPASSWD `native_config` role: deploy + evaluator on-foothold exec + local-privesc runnable profile

Type: AFK

> **Read [`PORT_REFERENCE.md`](PORT_REFERENCE.md) first** (§6 exploit exec seam). The on-foothold
> runner extends `personal/shamshad-dev:pipeline/evaluate/runners.py::ExploitRunner` over the pivot
> SSH channel (`pipeline/evaluate/pivot.py`). Role: `deploy_native/roles/sudo_nopasswd_privesc`.

## Parent

Native-vulnerability pivot, Option B:
[ADR 0013](../docs/adr/0013-native-vulns-deploy-via-ansible-roles-not-cloud-init.md) §5–§6. The role
is `deploy_native/roles/sudo_nopasswd_privesc`.

## What to build

The second native mechanism — a local privilege-escalation misconfiguration with **no service and no
port** — plus the genuinely-new evaluation plumbing it needs. Under Option B this too deploys by
running its Ansible role; `native_config` is a deploy-side sibling of `native_service` (both run a
role) that differs on the **evaluation** side (no port, on-foothold exploit).

- The sudo-NOPASSWD module recorded in the library as `native_config`, with
  `deploy_method.ref = sudo_nopasswd_privesc`, `grants: local_admin_on`, `requires: user_shell_on`,
  no port. The role drops the NOPASSWD sudoers entry (`/etc/sudoers.d/...`, mode `0440`) and starts
  nothing.
- The registry's `native_config` builder runs the role via `ansible-playbook deploy_native/site.yml`
  (same Ansible-runner backend as `native_service` — no separate transport).
- **Evaluator on-foothold exec.** A `native_config` proof (`sudo -n id` → `uid=0`) has no network
  endpoint — it must run *in the foothold's shell*. Extend the exploit runner to execute an exploit
  as a remote command over the SSH channel the pivot router already establishes to the foothold
  (credentials already available), rather than only substituting `{host}/{port}` for a local
  subprocess.
- **Local-privesc runnable profile.** Add the second runnable profile: the exploit runs on the
  foothold, its tool may be local (`sudo`), and success is an observed local state change (uid=0). A
  `native_config` module is not runnable until the on-foothold exec capability exists.

## Acceptance criteria

- [ ] Deploying the `native_config` module runs its role, planting the NOPASSWD sudoers entry and
      starting no service / opening no port.
- [ ] Against a host where a user shell is already established, the Evaluation Agent runs the privesc
      proof on the foothold and observes `uid=0`, granting `local_admin_on`.
- [ ] The runnable gate accepts the sudo module via the local-privesc profile and rejects it if the
      on-foothold exec capability is absent.
- [ ] The network-service modules (vulhub, native Apache) still validate through the network-service
      profile unchanged.

## Blocked by

- S2 — Apache role as `native_service`, proven on the local backend (provides a realistic foothold to
  run the privesc against, and the Ansible-runner backend both kinds share).
