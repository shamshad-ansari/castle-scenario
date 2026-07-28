# S6 — Full native chain scenario (Apache RCE → sudo privesc) validated end-to-end

Type: AFK

> **Read [`PORT_REFERENCE.md`](PORT_REFERENCE.md) first.** Composes S2 (native_service) + S5
> (native_config); the binding check is placement-time validation (RCE-user == sudoers-target-user).

## Parent

Native-vulnerability pivot, Option B:
[ADR 0013](../docs/adr/0013-native-vulns-deploy-via-ansible-roles-not-cloud-init.md) §5–§6.

## What to build

Compose the two native mechanisms into one chained scenario and prove the chain is *real*, not just
that each step works in isolation. The scenario: a native Apache 2.4.49 foothold whose RCE grants a
user shell, followed by the `native_config` sudo-NOPASSWD privesc that grants local admin on the same
host. Both deploy via their Ansible roles (S2, S5); this slice is unchanged in intent from the
original — the Option B mechanism does not alter what "a real chain" means.

- A scenario placing both native modules so the capability chain is `network_reachable →
  user_shell_on → local_admin_on`, validated by the token model end to end (each step's `requires` ⊆
  the accumulated attacker state from prior observed successes).
- **Cross-module user-identity binding check.** The chain is only real if the sudoers target user
  equals the user the Apache RCE actually executes as (the CGI / `www-data` user — the role deploys
  Apache to run the CVE as `www-data`). A NOPASSWD entry for a different account is a fake privesc a
  naive check would still pass. Add a placement-time validation check that the `native_config`
  sudoers target matches the upstream RCE execution user.
- Two consecutive PASS runs before the validated bundle is written to the corpus (existing policy).

## Acceptance criteria

- [ ] The chained scenario deploys (locally, and live per S4) and the Evaluation Agent validates the
      full chain: Apache RCE observed → user_shell_on granted → sudo privesc observed on the foothold
      → local_admin_on reached.
- [ ] A scenario whose sudoers target user does not match the RCE execution user is rejected by the
      new binding check (fake chain caught mechanically).
- [ ] The scenario passes two consecutive runs before being written to the corpus.

## Blocked by

- S4 — Apache `native_service` proven live on OpenStack.
- S5 — sudo-NOPASSWD `native_config`.
