# Architecture Decision Records

This directory holds one Markdown file per significant decision made on the native-vulnerability
work on `main`, in the order they were made. Every decision worth remembering later — a pivot, a
chosen mechanism over an alternative, a scoping call, a non-obvious gotcha we don't want to
rediscover — gets recorded here.

> Earlier exploratory ADRs (0001–0004) exist on the retired `shamshad-dev` reference branch and
> describe a different (cloud-init) mechanism. This log is the `main`-branch record and starts fresh.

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

- [0001](0001-native-vuln-role-conventions.md) — Native vulnerability role conventions and the
  ThinkPHP 5 RCE case study: the "app-on-a-runtime" stencil, per-role `verify.sh` + deploy-time
  self-verification, the version-fidelity rule, and the Composer/PHP gotchas the Docker image hides.
