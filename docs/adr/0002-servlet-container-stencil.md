# 0002. Servlet-container stencil for JVM web-app vulns (Struts2 S2-045 case study)

Date: 2026-07-20
Status: Accepted for `struts2_s2_045`. Extends ADR 0001; the cross-role points are Proposed,
pending WS-lead (Wasi) sign-off as additions to contract **C1**.

## Context

WS1 converts Vulhub container vulnerabilities into native VM vulnerabilities as Ansible roles.
ADR 0001 established three stencils: the "compiled service" (Apache from source, custom `systemd`
unit), the "misconfig" (sudo NOPASSWD), and the "app-on-a-runtime" (ThinkPHP/phpMyAdmin — an app on
a language runtime behind the distro's **own** web server via `mod_php`).

**Struts2 S2-045** (Vulhub `struts2/s2-045`, `vulhub/struts2:2.3.30`) is the first **JVM** web-app
vuln, and it does not fit the app-on-a-runtime stencil cleanly:

1. The runtime is a **JVM**, and the app is served by a **Java servlet container** (Tomcat), not by
   the distro web server. There is no `mod_php`-style distro service to reuse; Tomcat is downloaded
   and run on its own — closer to the Apache "compiled service" stencil than to ThinkPHP's.
2. Vulhub serves the showcase with `mvn jetty:run` at context `/`. Reproducing the Maven/Jetty
   dev-server on the VM is not the native-faithful artifact — the **`struts2-showcase.war`** is. The
   war is deployed into Tomcat (context `/struts2-showcase`); the flaw is entirely in Struts'
   multipart parser, so the container choice does not affect exploitability.

## Decision

**1. Add a "servlet-container" variant of the app-on-a-runtime stencil.** Its shape: install the
JDK, download + unpack an application server (Tomcat), deploy the vulnerable app as a **WAR**, and
run it under a **custom `systemd` unit** (`struts2-vuln.service`, `Type=forking` → `startup.sh`) with
`JAVA_HOME`/`CATALINA_*` in the environment. It reuses the app-on-a-runtime idea (runtime + app
artifact) but, like the Apache stencil, owns its `systemd` unit because the server is not a distro
package. `struts2_s2_045` is the reference implementation.

**2. Derive `JAVA_HOME` at deploy time, don't hardcode it.** A task resolves it from the installed
`java` (`dirname dirname readlink -f $(command -v java)`) and `set_fact`s it for the unit template,
so the role works across arches/JDK layouts without a per-arch default.

**3. The version-pin/assert rule (ADR 0001 §4) applies to the WAR's framework jar.** The role pins
`struts_version` and asserts `struts2-core-<version>.jar` is present in the *exploded* webapp — proof
the vulnerable Struts actually deployed, not merely that Tomcat serves something. S2-045 is patched
in 2.3.32 / 2.5.10.1, so the pin must stay in range.

**4. The self-verify + `verify.sh` conventions (ADR 0001 §2–§3, §5) carry over unchanged.** Signal
is `uid=`; the ground-truth exploit is the S2-045 `Content-Type` OGNL payload running `id`.

## Consequences

- **RCE lands as the service account (`tomcat`), not root.** Unlike the reference image (which runs
  Tomcat as root), the role runs Tomcat as a dedicated `tomcat` user, so the exploit proof is
  `uid=995(tomcat)`. This is more realistic and makes the role a natural **first stage** for a
  privesc chain (e.g. compose with `sudo_nopasswd_privesc`).
- **The container Level-3 gate has the known systemd-start limitation.** As with `apache2`
  (ADR 0001) and `mariadb` (phpMyAdmin role), `systemctl start` fails under Docker Desktop with
  `255/EXCEPTION`. The role test was completed by starting Tomcat directly and running `verify.sh`
  (`PASS uid=995(tomcat)` against the role-installed target); the OpenStack VM remains the final gate.
- **JVM emulation is heavy.** Under `--platform linux/amd64` on Apple Silicon the JVM runs via QEMU;
  Tomcat startup and the download of Tomcat + the Struts apps bundle make this role slower to test
  than the PHP roles. Capability is unaffected — the exploit fires — infra is just slower.
- **No shared/contract files changed.** Everything lives under
  `deploy_native/roles/struts2_s2_045/`; `pipeline/schema/models.py`, `pipeline/deploy/*`, and
  `requirements.txt` (WS2/Ryan-owned) are untouched. The deploy-side `ansible` + `community.docker`
  dependency noted in ADR 0001 is unchanged (no new dependency).
