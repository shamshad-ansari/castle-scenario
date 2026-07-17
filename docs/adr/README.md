# Architecture Decision Records

This directory holds one Markdown file per significant decision made on this project, in the
order they were made. Every decision worth remembering later — a pivot, a chosen mechanism over
an alternative, a scoping call — gets recorded here going forward, not just the big rewrites.

## Format

Each ADR is `NNNN-short-title.md`, numbered sequentially, and follows:

```markdown
# NNNN. Title

Date: YYYY-MM-DD
Status: Proposed | Accepted | Superseded by NNNN

## Context
What situation forced this decision. What alternatives existed.

## Decision
What we chose.

## Consequences
What this makes easier, what it makes harder, what it rules out.
```

## Index

- [0001](0001-native-vm-vulnerabilities-no-docker.md) — Deploy vulnerabilities as native VM
  processes via cloud-init, not Docker containers; first case: Apache CVE-2021-41773 + a new
  sudo-NOPASSWD privesc module.
- [0002](0002-native-deploy-method-kinds.md) — Native vulnerabilities extend the deploy-method enum
  with two sibling kinds (`native_service`, `native_config`) via a generic executor + declarative
  recipe split and a per-kind cloud-init builder dispatch; new mechanisms only per the extension rule.
- [0003](0003-native-artifact-provenance-and-delivery.md) — Native artifact provenance is
  reuse-castle-vm-in-place and arch-explicit; delivery is a separate live-path publish→boot-fetch
  step (the local backend reads artifacts in place).
- [0004](0004-native-vuln-blast-radius-and-validation.md) — No-container blast radius: teardown +
  fresh CREATE between runs becomes a required invariant, and the runnable gate splits into a
  network-service profile (with an arch preflight) and a local-privesc profile (needing on-foothold
  exec).

Design writeup behind 0002–0004: [`../design/native-vulnerability-extensibility.md`](../design/native-vulnerability-extensibility.md).
