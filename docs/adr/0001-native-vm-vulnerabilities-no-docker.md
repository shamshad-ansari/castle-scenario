# 0001. Deploy vulnerabilities as native VM processes via cloud-init, not Docker containers

Date: 2026-07-16
Status: Accepted

## Context

Every mechanism built so far (`pipeline/deploy/cloudinit.py`, `local.py`, `seeding.py`) plants a
Vulhub vulnerability by running `docker compose up` somewhere — at VM boot via cloud-init, on the
pipeline host, or over SSH. The vulnerable process has always lived inside a Docker container.

We decided to move away from Docker: the vulnerable service should run as a normal OS-level
process on the VM itself (installed via a package manager or pinned binary), so that lateral
movement and privilege escalation happen against a real host process, not a container boundary.

Two mechanisms were researched (see `vm-vulnerability-deploy-research.md`) for getting a
vulnerability onto a VM without Docker, both grounded in what the `castle-vm` sibling repo already
does:

- **A. Native install via cloud-init** — reuse the `user_data` boot-script passthrough we already
  patched into castle-vm's `OpenstackStackCreator.py` (currently local/uncommitted on that repo),
  and have the boot script `dpkg -i` / install a pinned package instead of `docker compose up`.
  Requires that one small existing patch (stock castle-vm has no boot-script hook at all — this
  prerequisite is the same for the Docker mechanism too, not something new).
- **B. Golden VM image bake** — build a qcow2 with the vulnerable package pre-installed (the same
  pattern `docker-code/CreateVMs/VelociraptorVMs/` already uses for Apache 2.4.49), upload it via
  castle-vm's existing generic `upload_openstack_images.py`, and reference it in the cloud-config
  `image_map`. Needs **zero** castle-vm code changes, but is a heavier per-vulnerability pipeline
  (new Vagrant/libvirt build project, slower iteration).

## Decision

Do **A** first: native package install driven by the existing cloud-init `user_data` seam. It
reuses infrastructure we've already proven live (the passthrough patch, the manifest, the
Evaluation Agent — none of which change), and is the smallest change that gets a real non-Docker
vulnerability running. B remains a follow-on option for vulnerabilities that can't be expressed as
a boot script.

First concrete conversion: **`vulhub:apache:cve-2021-41773`** (Apache 2.4.49 path traversal/RCE).
Chosen over the other `runnable` seed module (Jenkins CVE-2018-1000861) because castle-vm already
ships the exact vulnerable `.deb` packages
(`docker-code/CreatePackageFiles/Apache2.4.49PackageFiles/Deb/`) — no new package-build pipeline
needed, only a new cloud-init script that installs them natively instead of running them in a
container.

To reach the "sudo access" / lateral-movement goal on top of that foothold, we add one new module
type that doesn't exist yet: a **local Linux privesc misconfiguration**, planted the same way
castle-vm already plants AD misconfigurations (`vulnerable_adcs.yaml` — "misconfiguration applied
via Ansible/cloud-init, proven by a scripted exploit"). Specifically: a **NOPASSWD sudoers entry**
(over a SUID-binary alternative), because it maps directly onto the stated goal and is proven by a
simple `sudo -l` / `sudo <cmd>` check. `grants: local_admin_on:<asset>`, `requires:
user_shell_on:<asset>`.

## Consequences

- No changes needed to the manifest shape, Evaluation Agent, or pivot router — they're already
  transport-agnostic and don't care whether the service came from Docker or a native install.
- New work is scoped to: a `native_package` (or similarly named) `deploy_method.kind` on
  `ModuleRecord`, a new script-builder in `pipeline/deploy/cloudinit.py` alongside
  `vulhub_compose_script`, and one new seed module (sudo privesc) with its own
  `ground_truth_exploit`.
- The Docker/Vulhub-container mechanism (cloud-init + local docker-compose backends) is not
  deleted — it stays as-is for any module we don't convert. `deploy_method.kind` becoming a closed
  enum with more than one non-`castle_role` value is expected, not a smell.
- Option B (golden image bake) is deferred; revisit if a future vulnerability can't be expressed
  as a boot-time install (e.g., needs a specific pre-baked filesystem/account layout).
- From this decision forward, every further architecture/mechanism decision on this project gets
  its own ADR in `docs/adr/`, not just captured in chat or in `PLAN.md`/`summary.md`.
