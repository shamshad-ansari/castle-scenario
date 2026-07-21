# 0006. JVM-tarball role for a runtime-enabled vuln (Apache Solr CVE-2019-17558 case study)

Date: 2026-07-21
Status: Accepted for `solr_cve_2019_17558`. Applies ADR 0005 (JVM app-server-from-tarball stencil)
to a second product and refines the "what to arm at deploy time" rule. The cross-role points are
Proposed, pending WS-lead sign-off as additions to contract **C1**.

## Context

ADR 0005 established the "JVM app-server-from-tarball" stencil on the Tomcat CVE-2017-12615 role:
install a JDK, download the pinned server tarball from `archive.apache.org`, unpack into a fixed
home, run as a dedicated unprivileged account under a custom `systemd` unit, version-pin/assert,
self-verify, ship a `verify.sh`. Solr is the second JVM/servlet role and reuses that backbone
(OpenJDK 11, `/opt/solr`, `solr` user, `solr-vuln.service`). But CVE-2019-17558 differs from the
Tomcat case in one structural way that is worth recording, because the other JVM roles (Spring,
WebLogic, Confluence) split the same way:

- **Tomcat's vuln is armed by an install-time config edit** (`readonly=false` in `conf/web.xml`).
  The deployed state is already dangerous before any request.
- **Solr's vuln is not a config edit at all.** Stock Solr 8.2.0 is vulnerable as-shipped: the
  runtime **Config API** can register the `VelocityResponseWriter` with
  `params.resource.loader.enabled=true`, after which a request parameter supplies an arbitrary
  Velocity template that Solr renders (Velocity reaches `java.lang.Runtime` → RCE). Enabling the
  writer is the **attacker's first step**, not a deploy step. The only install-time preconditions
  are (1) the vulnerable version and (2) at least one **core** to exist (the `/solr/<core>/config`
  and `/select` endpoints are per-core; stock Solr ships with none).

## Decision

**1. Do not "arm" a runtime-enabled vuln at deploy time — only provide its preconditions.** When
the enabling action is part of the published exploit (here, the Config-API call that turns on the
Velocity writer), the role must **not** pre-apply it. The deployed state stays as close to a stock
install as the vuln allows; the role proves exploitability only inside its self-check. This keeps
fidelity to the real attack surface (the attacker does the enabling) and avoids leaving the target
in a state no real deployment would ship in. Rule of thumb extending ADR 0005 §3: **assert the
version that gates the vuln; apply only config that is a genuine precondition, not the exploit's own
first move.**

**2. A required datastore/core is a precondition — create it at deploy, as the service account.**
Solr needs a core for the exploit endpoints to resolve, so the role creates one (`demo`) via
`bin/solr create`, guarded on the `/solr/admin/cores` API for idempotency. It is run as the `solr`
user with **`runuser -u solr -- …`** (not Ansible `become_user`), because the service account keeps
a `nologin` shell (the ADR 0005 hardening choice) and `runuser -u … --` execs the command directly
without a login shell, so the core's on-disk files are owned by the running server. Creating the
core as root would leave root-owned files the `solr`-user server cannot write.

**3. Foreground the JVM through the vendor launcher, and disable the ulimit hard-check.** The unit
runs `bin/solr start -f -p <port>` (`Type=simple`); `-f` execs the JVM in the foreground, so a plain
`systemd` SIGTERM drives shutdown and **no `ExecStop`** is needed (an explicit `bin/solr stop` would
race a restart — same reasoning as ADR 0005 §4 for `catalina.sh`). `SOLR_ULIMIT_CHECKS=false` is set
in the unit because Solr's launcher aborts on low open-file/max-process limits; disabling the hard
check makes the unit start regardless of the host's limits.

**4. Everything else from ADR 0005 carries over unchanged.** JDK install + `JAVA_HOME` discovery
(`dirname $(dirname $(readlink -f $(command -v java)))`), tarball fetch from `archive.apache.org`,
version-pin via the server's own `bin/solr version` asserting `8.2.0` (fix landed after 8.3.1),
the single-start guard (enable-only → `flush_handlers` → non-racing `state: started`), the
deploy-time self-verify, and the `verify.sh` convention. Signal is `uid=`; the ground-truth exploit
is the three-request chain (discover core → enable Velocity writer → inject template running `id`).

## Consequences

- **RCE lands as the `solr` service account, not root** — realistic, and a natural first stage for a
  privesc chain (compose with `sudo_nopasswd_privesc`), same intent as the Tomcat/Apache/CGI roles.
  (Vulhub's container runs Solr as root; the native unprivileged user is a fidelity improvement.)
- **Second JVM-tarball role; confirms the stencil generalizes.** The JDK-plus-server-tarball backbone
  transferred with only the product-specific launcher (`bin/solr` vs `catalina.sh`) and the
  "runtime-enabled, not config-armed" distinction changing. Spring/WebLogic/Confluence clone the same.
- **Heavier flavor.** Pulls a JDK and a ~190 MB Solr; wants more than `m1.small`, matching the
  CANDIDATE_VULNS "heavy" note for the JVM/large vulns.
- **No shared/contract files changed.** Everything lives under
  `deploy_native/roles/solr_cve_2019_17558/` (plus this ADR); `pipeline/schema/models.py`,
  `pipeline/deploy/*`, and `requirements.txt` (WS2/Ryan-owned) are untouched, and `site.yml` is not
  edited (per the branch-per-role guardrail).
