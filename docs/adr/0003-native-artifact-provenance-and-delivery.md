# 0003. Native artifact provenance is reuse-castle-vm-in-place; delivery is a separate, arch-explicit boot-fetch step

Date: 2026-07-16
Status: Accepted

## Context

`native_service` modules (ADR-0002) install a pinned *vulnerable* software version onto the VM. Two
things Docker collapsed into "the image is on a registry" split apart on bare metal:

- **Provenance** — where the exact vulnerable bits come from.
- **Delivery** — how those bits reach a booting VM.

castle-vm already solves provenance for the first case: it pins vulnerable Apache 2.4.49 source
(`docker-code/Mirror/Apache_2.4.49/`, the `applied/2.4.49-4` branch) and builds real `.deb`s from it
in a Docker **build** container (`docker-code/CreatePackageFiles/Apache2.4.49PackageFiles/Deb/*.deb`,
Docker as a build tool only). But apt-pinning that version from a live/snapshot repo is not an
option — distros patched 2.4.49 out within days, which is *why* castle-vm builds it from source.

The shipped Apache debs are **arm64** (built on an Apple-Silicon Mac); the live range VMs are very
likely x86_64 and their architecture is currently unconfirmed. And the ~6 MB deb set is far too large
to inline in Nova `user_data`, so the Vulhub trick (the VM `git clone`s the artifact from public
GitHub at boot) has no in-place equivalent — the debs live on the pipeline host, not on a URL the VM
can reach.

Full analysis: `docs/design/native-vulnerability-extensibility.md` §6–§7.

## Decision

**Provenance: reuse castle-vm's existing artifacts in place.** A native recipe's `artifacts` refs
point at castle-vm-relative paths (`castle-vm:docker-code/CreatePackageFiles/...`). New CVEs are
built the same way — Docker as a build tool — landing under `CreatePackageFiles`. No separate
artifact store and no binaries vendored into castle-scenarios.

**Artifacts are arch-explicit.** Refs may carry a `{arch}` placeholder resolved on the VM at boot
(`dpkg --print-architecture`). A `native_service` module whose artifacts do not resolve for the
target arch is `runnable: false` (enforced by the gate, ADR-0004) — so the arm64/amd64 uncertainty
becomes an explicit precondition, never a silent live-deploy failure.

**Delivery is a distinct step, per backend:**
- **Local backend** reads the sibling-repo artifacts by local path — no publish step. This makes
  local the place to prototype native modules first.
- **Live OpenStack backend** requires a **publish → boot-fetch** step: the Deployment Agent publishes
  the recipe's artifacts to a location the booting VM can GET, and the boot script `curl`s them into
  `/opt/castle-artifacts/` before `setup` runs. That a publish step exists is committed here; the
  concrete transport (per-deploy HTTP endpoint vs object store vs config-drive) is deferred to the
  first live native deploy.

## Consequences

- For a CVE castle-vm already built (Apache), provenance is nearly free — reference the path. For any
  *new* CVE, provenance (clone exact source, write a `CreatePackageFiles` build, verify it installs
  **and** is exploitable) is the dominant one-time cost and is what undercuts the "just add a data
  row" pitch. Native is cheap to deploy per converted vuln, expensive to convert one.
- Reuse-in-place couples recipes to castle-vm's directory layout; a moved path breaks a ref, caught
  by the runnable gate's artifact-resolvability check.
- The Apache debs likely need a one-time amd64 `CreatePackageFiles` rebuild before the Apache module
  is runnable on the range — a caveat on ADR-0001's "reuse the existing debs, no new build" cost
  premise, not a change to the native-via-cloud-init mechanism.
- The live publish→boot-fetch step is the single biggest operational difference from Vulhub and
  depends on VM egress (true on the kw cloud). An artifact too large/stateful to boot-deliver is the
  signal to fall back to Option B (golden-image bake, deferred in ADR-0001).
- `native_config` needs no artifacts, so none of the delivery machinery applies to it.
