# S3 — Confirm the Apache role builds on the range OS/arch (build-on-target; arch problem retired)

Type: AFK

> **Read [`PORT_REFERENCE.md`](PORT_REFERENCE.md) first.** This slice shrank drastically under
> Option B (build-on-target retires the prebuilt-deb arch problem) — confirm before doing any deb work.

## Parent

Native-vulnerability pivot, Option B:
[ADR 0013](../docs/adr/0013-native-vulns-deploy-via-ansible-roles-not-cloud-init.md) §3.

## What to build

> **Re-scoped and drastically reduced from the original.** The original S3 rebuilt amd64 Apache
> `.deb` packages and added `{arch}`-placeholder resolution, because the cloud-init design shipped
> prebuilt arm64 debs that would not install on an x86_64 range VM. Under Option B the Apache role
> **builds httpd 2.4.49 from source on the target over SSH**, so it produces target-arch binaries by
> construction. The prebuilt-deb arch mismatch — and with it the whole rebuild + arch-resolution
> effort — is retired. What remains is a build-portability confirmation.

- Confirm the live range VM OS/architecture (a fact-gather, not a design call).
- Confirm the Apache role's from-source build **succeeds on that OS/arch** — the build toolchain and
  dependencies the role installs are present/available on the range image, and the role's
  deploy-time self-check passes there (the S2 self-check, but on the range OS rather than the local
  throwaway box).
- Record any range-image gap the role must handle (missing build-essential, a pinned dependency the
  offline range can't fetch, etc.) as a role prerequisite, so a build failure is a known precondition
  rather than a silent live-deploy failure. This is the Option B analogue of the original's
  "artifacts do not resolve for the target arch ⇒ not runnable" gate.

## Acceptance criteria

- [ ] The range VM OS/architecture is confirmed and recorded.
- [ ] The Apache role builds and self-checks cleanly on the range OS/arch (or the exact gaps are
      recorded as role prerequisites).
- [ ] The runnable gate reports the Apache module not-runnable if its build prerequisites are known
      to be unmet on the target (build-portability surfaced, not silent).
- [ ] No prebuilt-deb rebuild and no `{arch}` placeholder machinery is introduced (confirm the
      original arch work is genuinely unnecessary under build-on-target).

## Blocked by

- S1 — the ported spine, native schema, and the Ansible-runner deploy backend.

## Notes

Runs in parallel with S2. May be closable almost immediately if the range image already carries the
role's build toolchain — in which case this slice's value is the recorded confirmation. If the range
is severely locked down (no build tools, no egress for dependencies), that is the signal to revisit
prebuilt artifacts or Option B's golden-image fallback — escalate rather than silently expanding scope.
