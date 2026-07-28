# S2 — Apache 2.4.49 role as `native_service`, proven on the local backend

Type: AFK

> **Read [`PORT_REFERENCE.md`](PORT_REFERENCE.md) first** (esp. §4 Ansible runner, §6 runnable gate).
> Depends on the S1 spine being ported. Role: `deploy_native/roles/apache_cve_2021_41773` (its
> `verify.sh` is the exploit + preflight).

## Parent

Native-vulnerability pivot, Option B:
[ADR 0013](../docs/adr/0013-native-vulns-deploy-via-ansible-roles-not-cloud-init.md). The role is
`deploy_native/roles/apache_cve_2021_41773`.

## What to build

The first native vulnerability proven end-to-end on the OpenStack-free local loop — the tracer
bullet for the whole pivot. Under Option B the vulnerability is deployed by **running the existing
Apache Ansible role over SSH**, not by a cloud-init boot script. On the local backend the target is
a **throwaway container used as a VM stand-in** (an SSH-reachable Ubuntu box, Docker as a disposable
test boundary — not as the vuln's runtime), so nothing is installed on the developer's machine and
the fast iteration loop is preserved.

End to end:

- The Apache 2.4.49 module recorded in the library as `native_service`, with
  `deploy_method.ref = apache_cve_2021_41773` (the role) and the module's port. No `artifacts`/
  `setup` data — the role already builds httpd 2.4.49 from source, drops the vulnerable `httpd.conf`
  (the `cgi-bin` + `Require all granted` recipe the CVE needs), and installs its systemd unit.
- The local backend brings up the throwaway SSH-reachable target, generates a one-host inventory
  pointing at it, runs `ansible-playbook deploy_native/site.yml` limited to the Apache role, and maps
  the resulting port into the manifest exactly as the vulhub path mapped a compose port.
- The role's **deploy-time self-check** is the deploy preflight (per ADR 0013 §5): a role that does
  not apply cleanly / whose self-check fails is a failed deploy, surfaced, not silent.
- Runnable gate: relax any `kind == "vulhub"` assertion to a positive "deployable end-to-end here"
  check, add the **network-service** runnable profile (exploit uses only `{host}/{port}`, a
  self-contained remote tool, a real `success_signal`), and make the `native_service` preflight
  "the role applies + `verify.sh` passes" (not the retired artifact/arch check).
- The role's existing curl exploit (`/cgi-bin/.%2e/...` path traversal / RCE asserting the
  `root:x:0:0` line, per the role's `verify.sh`) passes against the locally-deployed native Apache.

## Acceptance criteria

- [ ] The local backend runs the Apache role against the throwaway target and the Evaluation Agent
      reaches + exploits it end-to-end (reachability PASS, exploit `success_signal` observed).
- [ ] The native Apache runs as a real OS process **inside the throwaway boundary** — deploying it
      does not install Apache on the pipeline host.
- [ ] The runnable gate marks the Apache module runnable via the network-service profile, with the
      preflight being the role's own deploy-time self-check / `verify.sh`.
- [ ] Any pre-existing vulhub local path (if ported in S1) is unaffected (regression check).

## Blocked by

- S1 — the ported spine, native schema, and the Ansible-runner deploy backend.
