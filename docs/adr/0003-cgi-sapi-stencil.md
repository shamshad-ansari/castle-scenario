# 0003. CGI-SAPI stencil for interpreter-as-CGI vulns (PHP-CGI CVE-2012-1823 case study)

Date: 2026-07-20
Status: Accepted for `php_cgi_cve_2012_1823`. Extends ADR 0001; the cross-role points are Proposed,
pending WS-lead (Wasi) sign-off as additions to contract **C1**.

## Context

WS1 converts Vulhub container vulnerabilities into native VM vulnerabilities as Ansible roles.
ADR 0001 established the "app-on-a-runtime" stencil (ThinkPHP / phpMyAdmin — a PHP app behind the
distro web server via **`mod_php`**), the "compiled service" stencil (Apache from source, custom
`systemd` unit), and the version-pin/assert + self-verify + `verify.sh` conventions.

**PHP-CGI CVE-2012-1823** (Vulhub `php/CVE-2012-1823`, `vulhub/php:5.4.1-cgi`) does not fit
app-on-a-runtime cleanly, for two reasons:

1. **The vulnerable surface is the CGI SAPI itself, not the app.** `php-cgi`'s `cgi_main` treats a
   query string with no literal `=` as command-line arguments (RFC 3875), so `-d` flags can be
   injected to turn on `allow_url_include` + `auto_prepend_file=php://input`. Serving the app through
   `mod_php` (as the app-on-a-runtime stencil does) would run PHP in-process and the bug would not
   exist. The role must serve PHP **as a CGI** — the opposite wiring.
2. **No modern distro ships a vulnerable PHP.** The fix landed in PHP 5.4.2 / 5.3.12 (2012), so the
   interpreter has to be **built from source**, like the Apache "compiled service" stencil — but the
   artifact is an interpreter reached over CGI, not a standalone daemon with its own unit.

## Decision

**1. Add a "CGI-SAPI" variant of the app-on-a-runtime stencil.** Its shape: build the vulnerable
interpreter from source, place its CGI binary where the **distro web server** can exec it, and wire
requests to it via **`mod_actions` + `mod_cgid`** (`Action <handler> /cgi-bin/<binary>` +
`AddHandler <handler> .<ext>`) — explicitly **not** the in-process module (`mod_php`). Like the rest
of app-on-a-runtime it reuses the distro web server and its `apache2.service` (no custom `systemd`
unit); like the compiled-service stencil it builds the runtime from source. `php_cgi_cve_2012_1823`
is the reference implementation.

**2. Build the interpreter minimally (`--enable-cgi --disable-all`).** The exploit needs only core +
`ext/standard` (`system`/`shell_exec`) + the `php://input` stream wrapper, all always compiled.
Skipping every optional extension keeps the surface exactly what the CVE requires and sidesteps the
openssl-3 / libxml2 / modern-header friction of compiling a 2012 interpreter against a current
toolchain.

**3. Carry a `*_cflags` knob to build old source on a modern compiler.** gcc 14 promotes
implicit-function-declaration / implicit-int to hard errors, breaking both configure feature-tests
and the old sources. The role sets `CFLAGS`/`CPPFLAGS` to downgrade those to warnings and restore
`-fcommon`. This generalises to any "build a pre-2015 runtime" role.

**4. `mod_actions` is load-bearing, not incidental.** It preserves the original `QUERY_STRING`
(so the argv injection survives) and sets `REDIRECT_STATUS` (which `php-cgi`'s default
`cgi.force_redirect` guard requires). The role disables the distro `serve-cgi-bin` conf so its own
vhost owns the `/cgi-bin/` `ScriptAlias` with no duplicate-alias warning.

**5. The version-pin/assert rule (ADR 0001 §4) applies to the built binary.** The role pins
`php_version` and asserts `php-cgi -v` reports it — proof the vulnerable interpreter actually built,
not merely that Apache serves something. Patched at 5.4.2 / 5.3.12, so the pin must stay below that.

**6. The self-verify + `verify.sh` conventions (ADR 0001 §2–§3, §5) carry over unchanged.** Signal
is `uid=`; the ground-truth exploit is the CVE-2012-1823 query-string argument injection running
`id` via a `php://input` prepend.

## Consequences

- **RCE lands as the Apache service account (`www-data`), not root** — realistic, and a natural first
  stage for a privesc chain (e.g. compose with `sudo_nopasswd_privesc`), same as the `tomcat`-account
  outcome noted for `struts2_s2_045` in ADR 0002.
- **Old-source build is the main risk, and it is confined to one knob.** If 5.4.1 will not compile on
  a future toolchain, `php_build_cflags` is the first lever and the `< 5.3.12` line is an
  equally-vulnerable fallback. The exploit/serving design is independent of which vulnerable version
  builds.
- **`verify.sh` is proven against the reference image; the full role is VM-gated.** `verify.sh`
  returns `PASS … uid=33(www-data)` against `vulhub/php:5.4.1-cgi` (2026-07-20), so the exploit,
  path, and signal are correct independent of the native build. The build + deploy chain's final gate
  is an Ubuntu 24.04 OpenStack VM (the container Level-3 gate does not build/run this cleanly under
  QEMU/Docker for the same systemd/emulation reasons ADR 0001/0002 document).
- **No shared/contract files changed.** Everything lives under
  `deploy_native/roles/php_cgi_cve_2012_1823/`; `pipeline/schema/models.py`, `pipeline/deploy/*`, and
  `requirements.txt` (WS2/Ryan-owned) are untouched, and the role uses only `ansible.builtin`
  modules + `a2enmod`/`a2ensite` shell-outs (no new collection dependency).
