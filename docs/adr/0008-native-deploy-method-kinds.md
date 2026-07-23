# 0008. Native vulnerabilities extend the deploy-method enum with two sibling kinds, driven by an executor + recipe split

Date: 2026-07-16
Status: Accepted

## Context

ADR-0007 committed to running vulnerabilities as native OS processes via cloud-init instead of
Docker containers. The open follow-on question: as we add native vulnerabilities beyond the first,
does each need new code, or can a small number of generic mechanisms cover most cases — the way a
single `vulhub_compose_script` covers every Vulhub entry today?

`docker compose up -d` is uniform because a container image bundles *what gets installed*, *how it
installs*, *how it starts*, and *how it is reached* into one artifact. On bare metal those four
decisions split apart and only the port is uniform, so a literal one-size-fits-all native script is
not feasible. Two native modules are committed in ADR-0007 — Apache 2.4.49 (a network service) and a
sudo-NOPASSWD privesc (a local misconfiguration with no service or port) — and they are different
*shapes*, not two parameterizations of one shape.

`deploy_method.kind` is a closed `Literal["vulhub", "castle_role", "image_version"]`. Deploy-time
dispatch is hard-wired to `vulhub` in four places: `_inject_cloud_init` and the `local.py` /
`seeding.py` artifact filters (all `kind == "vulhub"`) and the runnable-gate test.

Full design and rejected alternatives: `docs/design/native-vulnerability-extensibility.md`.

## Decision

Add **two** native sibling kinds to the closed enum, chosen so each mirrors an existing kind rather
than being arbitrary:

- **`native_service`** — the native sibling of `vulhub`: acquire a pinned artifact, install it,
  start it as an OS service on a port.
- **`native_config`** — the Linux-local, cloud-init-applied sibling of `castle_role`: apply a local
  misconfiguration; no artifact, no service, no port.

Each kind is a **generic install executor** (code, one per kind) driven by a **declarative recipe**
(data, per module). `DeployMethod` gains native-only optional fields (`artifacts`, `setup`,
`service`), à la carte in castle-vm's own style, `None` for the existing kinds — not a
discriminated-union rewrite. A native module is therefore *new data + a small authored shell
fragment*, not new pipeline code.

The emitter side is refactored from four hard-coded `kind == "vulhub"` call sites to a **per-kind
builder registry** in `cloudinit.py` (`{kind: user_data_builder}`); the three builders share the
existing scaffold helpers and differ only in the middle. Adding a mechanism becomes one registry
entry + one builder.

**Extension rule (the durable commitment):** a new native module that fits an existing executor is a
`modules.jsonl` data row (plus artifact provenance). A new module whose install *shape* no existing
executor can express earns a new `kind` and a new executor — and that addition gets its own ADR and
a code review. We do **not** enumerate a fuller taxonomy (apt_pin / tarball_systemd / …) up front;
artifact *format* (deb/tarball/war) is a recipe field, not a kind.

## Consequences

- Common "install version X of software Y and start it" vulnerabilities become data rows against
  `native_service`; the `artifacts` + `setup` fields absorb deb/tarball/war without a new kind.
- Honest cost caveat: a native data row carries small per-CVE bash and (via ADR-0009) real
  per-CVE provenance work, so it is cheaper than new code but not as free as a Vulhub `(dir, port)`
  row. The dominant cost is provenance, not the mechanism.
- The Docker/Vulhub path is untouched and kept indefinitely; not every vulnerability is worth or
  able to be converted (multi-container Vulhub entries do not decompose to one-VM-one-service). The
  enum growing past one non-`castle_role` value is expected, not a smell.
- The four hard-coded `kind == "vulhub"` sites (deploy inject, `local.py`, `seeding.py`, runnable
  test) must move to the registry / a positive "deployable-here" check; validation specifics are in
  ADR-0010.
- `native_config` folds cleanly next to `castle_role` on the deploy side but has evaluation
  consequences (no port; on-foothold exploit) recorded in ADR-0010.
