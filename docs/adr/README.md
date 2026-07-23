# Architecture Decision Records

This directory holds one Markdown file per significant decision made on the native-vulnerability
work on `main`, in the order they were made. Every decision worth remembering later — a pivot, a
chosen mechanism over an alternative, a scoping call, a non-obvious gotcha we don't want to
rediscover — gets recorded here.

> ADRs 0001–0006 record the native-vulnerability **Ansible role** work (the `deploy_native/roles/*`
> stencils and their per-role `verify.sh`). ADRs 0007–0010 were imported from the `shamshad-dev`
> line and record the **closed-loop pipeline's** native deploy-method design (cloud-init recipes,
> artifact provenance, blast-radius/validation); they were originally numbered 0001–0004 there and
> renumbered here so both sets coexist. `docs/design/native-vulnerability-extensibility.md` is the
> long-form design behind 0007–0010.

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

### Native-vulnerability Ansible roles (`deploy_native/roles/*`)

- [0001](0001-native-vuln-role-conventions.md) — Native vulnerability role conventions and the
  ThinkPHP 5 RCE case study: the "app-on-a-runtime" stencil, per-role `verify.sh` + deploy-time
  self-verification, the version-fidelity rule, and the Composer/PHP gotchas the Docker image hides.
- [0002](0002-servlet-container-stencil.md) — Servlet-container stencil for JVM web-app vulns
  (Struts2 S2-045 case study).
- [0003](0003-cgi-sapi-stencil.md) — CGI-SAPI stencil for interpreter-as-CGI vulns
  (PHP-CGI CVE-2012-1823 case study).
- [0004](0004-cgi-interpreter-shebang-stencil.md) — CGI-interpreter-by-shebang stencil for
  shell/runtime-injection vulns (Shellshock CVE-2014-6271 case study).
- [0005](0005-jvm-appserver-tarball-stencil.md) — JVM app-server-from-tarball stencil for
  servlet-container vulns (Tomcat CVE-2017-12615 case study).
- [0006](0006-jvm-tarball-runtime-enabled-vuln.md) — JVM-tarball role for a runtime-enabled vuln
  (Apache Solr CVE-2019-17558 case study).

### Closed-loop pipeline native deploy design (imported from `shamshad-dev`)

- [0007](0007-native-vm-vulnerabilities-no-docker.md) — Deploy vulnerabilities as native VM
  processes via cloud-init, not Docker containers.
- [0008](0008-native-deploy-method-kinds.md) — Native vulnerabilities extend the deploy-method
  enum with two sibling kinds (`native_service` / `native_config`), driven by an executor + recipe split.
- [0009](0009-native-artifact-provenance-and-delivery.md) — Native artifact provenance is
  reuse-castle-vm-in-place; delivery is a separate, arch-explicit boot-fetch step.
- [0010](0010-native-vuln-blast-radius-and-validation.md) — Native-process vulnerabilities:
  teardown-between-runs invariant and per-profile runnable gate.
