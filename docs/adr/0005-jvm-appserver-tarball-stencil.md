# 0005. JVM app-server-from-tarball stencil for servlet-container vulns (Tomcat CVE-2017-12615 case study)

Date: 2026-07-21
Status: Accepted for `tomcat_cve_2017_12615`. Extends ADR 0001. The cross-role points are
Proposed, pending WS-lead sign-off as additions to contract **C1**.

## Context

WS1 converts Vulhub container vulnerabilities into native VM vulnerabilities as Ansible roles.
ADR 0001 established two runtime stencils — "app-on-a-runtime" (`mod_php` behind distro Apache)
and "compiled service" (build the vulnerable server from source, custom `systemd` unit) — plus
the version-pin/assert + deploy-time self-verify + `verify.sh` conventions. ADR 0003/0004 added
CGI variants. None of them fit a **JVM servlet container**:

- The vulnerable artifact is **Apache Tomcat 8.5.19**, distributed as a prebuilt binary tarball,
  not a distro package (no `apache2`-style service to reuse) and not something you compile from
  source (compiling Tomcat is pointless — the official binary release *is* the artifact).
- It needs a **JRE/JDK** on the host (this role installs `openjdk-11-jdk-headless`; Tomcat 8.5.19
  runs cleanly on Java 11) — a heavier dependency than the PHP/CGI roles, so JVM roles want a
  bigger VM flavor.
- The **vulnerability is a configuration flag plus a version-gated bypass**, not a code bug in a
  build:
  1. Vulhub sets `readonly=false` on the DefaultServlet in `conf/web.xml`, which enables HTTP
     `PUT` writes into the web root.
  2. On this Tomcat line the `.jsp` write-suffix filter is bypassable with a **trailing slash**
     (`PUT /poc.jsp/`), so a JSP webshell lands on disk and Jasper compiles/executes it on `GET`.
     Later 8.5.x releases fixed the bypass, so `readonly=false` alone is not sufficient — the
     version still matters.

## Decision

**1. Add a "JVM app-server-from-tarball" stencil.** Its shape: install a JRE/JDK; download the
pinned server binary tarball from `archive.apache.org`; unpack it into a fixed home
(`/usr/local/tomcat`); apply the vulnerability as a **config edit** (`conf/web.xml`); run it as a
dedicated unprivileged service account (`tomcat`) under a **custom `systemd` unit** (`Type=simple`,
`ExecStart=catalina.sh run` in the foreground, `JAVA_HOME`/`CATALINA_HOME`/`CATALINA_BASE` via
`Environment=`). `tomcat_cve_2017_12615` is the reference implementation. This is the base other
JVM/servlet roles (Solr, Spring, WebLogic, Confluence) should clone — they share the
JDK-plus-server-tarball backbone.

**2. Discover `JAVA_HOME` at deploy time; do not hardcode it.** A task resolves it from the
installed `java` (`dirname $(dirname $(readlink -f $(command -v java)))`) and feeds it to both the
version assert and the `systemd` unit, so the role is not pinned to one distro's JVM path.

**3. Version-pin by the server's own runtime version (refines ADR 0001 §4).** The role runs
`bin/version.sh` (which needs `JAVA_HOME`) and asserts `Apache Tomcat/8.5.19` before wiring the
vuln, because the trailing-slash bypass — not the `readonly=false` flag — is the version-gated
part. When the vulnerability is "config flag + version-gated bypass," assert the version that
gates the *bypass*, and treat the config edit as the enabling condition.

**4. Make the config edit idempotent and guard the single service start.** The `readonly=false`
`<init-param>` is inserted before the DefaultServlet's unique `<load-on-startup>1</load-on-startup>`
line (JspServlet uses `3`), guarded by a presence check so re-runs do not double-insert. The unit
is started exactly once via the notified restart handler after `flush_handlers`, with a following
non-racing `state: started` safety net — **do not** also issue an explicit `state: started` before
the handler: two `catalina.sh` starts race for ports 8080/8009/8005 and throw a `BindException`
(exit 255). The unit carries **no `ExecStop`** — `catalina.sh run` execs `java` as the main
process, so a plain `systemd` SIGTERM drives the JVM's graceful shutdown; an explicit
`catalina.sh stop` (which talks to the 8005 shutdown port) races a restart.

**5. The self-verify + `verify.sh` conventions (ADR 0001 §2–§3, §5) carry over unchanged.** Signal
is `uid=`; the ground-truth exploit is `PUT /poc.jsp/` (trailing-slash bypass) of a small JSP
command webshell, then `GET /poc.jsp?cmd=id`.

## Consequences

- **RCE lands as the `tomcat` service account, not root** — realistic, and a natural first stage
  for a privesc chain (e.g. compose with `sudo_nopasswd_privesc`), same intent as the Apache/CGI
  roles. (Vulhub's container runs Tomcat as root; the native role's dedicated unprivileged user is
  a fidelity improvement, not a regression.)
- **First JVM role; establishes the flavor-size expectation.** JVM/servlet roles pull a JDK and a
  ~10 MB+ server and want more than `m1.small`, matching the CANDIDATE_VULNS "heavy" note.
- **Native end-to-end proven, exploit-wise.** Tomcat 8.5.19 installed from the archive tarball with
  `readonly=false` and run as `tomcat` was exploited by the real `PUT`→`GET` chain in an amd64
  Ubuntu 24.04 container (`PUT 201` → `uid=995(tomcat)`); `verify.sh` also passes against the
  Vulhub reference image (`vulhub/tomcat:8.5.19` + `readonly=false`, `uid=0(root)`). As with the
  other roles, only the `systemd` service *start* is deferred to a real VM (Docker Desktop
  `systemd` friction, per ADR 0001/0002 — the same `catalina.sh run` starts cleanly in <1 s when
  launched directly as the `tomcat` user), and that path is already proven for the other services.
- **No shared/contract files changed.** Everything lives under
  `deploy_native/roles/tomcat_cve_2017_12615/`; `pipeline/schema/models.py`, `pipeline/deploy/*`,
  and `requirements.txt` (WS2/Ryan-owned) are untouched.
