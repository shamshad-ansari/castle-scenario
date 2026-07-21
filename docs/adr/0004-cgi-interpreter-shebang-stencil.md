# 0004. CGI-interpreter-by-shebang stencil for shell/runtime-injection vulns (Shellshock CVE-2014-6271 case study)

Date: 2026-07-21
Status: Accepted for `bash_cve_2014_6271`. Extends ADR 0001 and ADR 0003; the cross-role points
are Proposed, pending WS-lead (Wasi) sign-off as additions to contract **C1**.

## Context

WS1 converts Vulhub container vulnerabilities into native VM vulnerabilities as Ansible roles.
ADR 0001 established the "app-on-a-runtime" (`mod_php`) and "compiled service" stencils plus the
version-pin/assert + self-verify + `verify.sh` conventions. ADR 0003 added the **CGI-SAPI**
variant for `php_cgi_cve_2012_1823`: build the vulnerable interpreter from source and reach it as
a CGI via **`mod_actions` + `mod_cgid`**, because the vulnerable surface *is* the CGI SAPI and the
argv injection needs `mod_actions` to preserve `QUERY_STRING` / set `REDIRECT_STATUS`.

**Shellshock CVE-2014-6271** (Vulhub `bash/CVE-2014-6271`, `vulhub/bash:4.3.0-with-httpd`) is also
"a vulnerable interpreter reached over CGI," but differs from the php-cgi case on three axes that
are worth pinning down so future shell/runtime-injection roles copy the right thing:

1. **The vulnerable interpreter is reached indirectly, through a CGI script's shebang.** Vulhub
   ships two CGI scripts: `victim.cgi` (`#!/usr/local/bash-4.3.0/bin/bash` → the vulnerable build)
   and `safe.cgi` (`#!/bin/bash` → the patched system shell). The web server executes an ordinary
   `.cgi` script; the vulnerable artifact is whatever shell that script's shebang names. There is
   no interpreter-as-handler wiring (`Action`/`AddHandler <interp>`) at all.
2. **The injection vector is a CGI environment variable, not query-string argv.** Apache turns
   request headers into env vars (`User-Agent` → `HTTP_USER_AGENT`); a vulnerable bash imports an
   env var shaped like a function definition on startup and runs the trailing command. `mod_cgid`
   sets those env vars **on its own** — so, unlike ADR 0003, **`mod_actions` is not used**, and
   `QUERY_STRING` / `REDIRECT_STATUS` are irrelevant.
3. **Vulnerability is not a version string.** The fix is a bash *patch* (`4.3-025`), not a new
   tarball version — an unpatched and a patched bash can both report `4.3`. A version assert would
   be misleading.

## Decision

**1. Add a "CGI-interpreter-by-shebang" variant of the app-on-a-runtime stencil.** Its shape:
build the vulnerable interpreter from source, deploy an ordinary CGI script whose **shebang**
points at that build, and let the **distro web server** run the script as CGI via **`mod_cgid`
+ `AddHandler cgi-script .cgi`** — no `mod_actions`, no interpreter-as-handler. Like the rest of
app-on-a-runtime it reuses the distro `apache2.service` (no custom `systemd` unit); like the
compiled-service / CGI-SAPI stencils it builds the runtime from source. `bash_cve_2014_6271` is
the reference implementation. Also deploy the Vulhub **negative-control** script (`safe.cgi`,
shebang = patched system shell) for fidelity — it documents, in-target, that the flaw is the
interpreter and not the CGI.

**2. When the vuln is a patch level, prove it functionally, not by version string (refines ADR
0001 §4).** The role sets an environment variable to a Shellshock function definition and runs the
built bash; a vulnerable bash echoes a marker, a patched one does not. This `assert` — not
`bash --version` — is the version-pin gate, because the tarball version alone does not distinguish
vulnerable from patched. Generalises to any "vulnerability is a backported patch, not a release"
role.

**3. Reuse the ADR 0003 §3 `*_cflags` knob to build old source on a modern compiler.** `bash 4.3`
(2014) builds on gcc 13/14 with the same `-fcommon -Wno-implicit-function-declaration
-Wno-implicit-int -Wno-error` flags the php-cgi role uses. (In practice bash 4.3 compiled clean on
gcc 13.3; the knob stays as insurance for newer toolchains.)

**4. The self-verify + `verify.sh` conventions (ADR 0001 §2–§3, §5) carry over unchanged.** Signal
is `uid=`; the ground-truth exploit is the CVE-2014-6271 `User-Agent` header injection running `id`
via `victim.cgi`.

## Consequences

- **RCE lands as the Apache service account (`www-data`), not root** — realistic, and a natural
  first stage for a privesc chain (e.g. compose with `sudo_nopasswd_privesc`), same as
  `php_cgi_cve_2012_1823` and `struts2_s2_045`.
- **Two near-identical CGI stencils now exist; pick by injection vector.** ADR 0003 (CGI-SAPI,
  `mod_actions`) when the vulnerable surface is the interpreter's own CGI request handling and the
  payload rides the query string / argv. ADR 0004 (CGI-by-shebang, `mod_cgid` only) when the
  interpreter is reached through an ordinary CGI script and the payload rides CGI **env vars**
  (headers). Same "build-from-source runtime behind distro Apache" backbone; the load-bearing
  difference is `mod_actions` vs. plain `AddHandler cgi-script`.
- **Fully Level-3 proven, unlike php-cgi.** bash 4.3 is a small, self-contained build with no
  DB/OpenSSL friction, so the whole chain — source build, functional vuln probe, and the real HTTP
  exploit through distro `apache2` + `mod_cgid` — was reproduced in an amd64 Ubuntu 24.04
  container (`uid=33(www-data)`); `verify.sh` also passes against the Vulhub reference image. Only
  the `systemd` service *start* is deferred to a real VM (Docker Desktop `systemd` friction, per
  ADR 0001/0002), and that path is already proven for the other Apache roles.
- **No shared/contract files changed.** Everything lives under
  `deploy_native/roles/bash_cve_2014_6271/`; `pipeline/schema/models.py`, `pipeline/deploy/*`, and
  `requirements.txt` (WS2/Ryan-owned) are untouched, and the role uses only `ansible.builtin`
  modules + `a2enmod`/`a2ensite` shell-outs (no new collection dependency).
