# 0001. Native vulnerability role conventions (ThinkPHP 5 RCE case study)

Date: 2026-07-20
Status: Accepted for `thinkphp_5_rce`. The cross-role conventions below are Proposed, pending
WS-lead (Wasi) sign-off as additions to contract **C1** in `NATIVE_VULN_WORKPLAN.md`.

## Context

WS1 converts 20 Vulhub container vulnerabilities into native VM vulnerabilities as Ansible roles
(`deploy_native/roles/<vuln>/`). The two roles that existed before this — `apache_cve_2021_41773`
(compiles httpd from source, runs a custom `systemd` unit) and `sudo_nopasswd_privesc` (a local
misconfig with a built-in `assert`) — did not cover the most common Vulhub shape: **a web
application running on a language runtime** (PHP/Java/Python) behind the distro's own web server.

Converting the first of these, **ThinkPHP 5 RCE** (Vulhub `thinkphp/5-rce`, the unauthenticated
`invokefunction` → `call_user_func_array` → `system` GET), surfaced a class of problems that the
prebuilt Docker image completely hides — several of which would have produced a role that *deploys
successfully but is not actually exploitable*. We verified the role end-to-end locally (no VM) by
running it against an amd64 Ubuntu 24.04 systemd container and firing the real exploit
(`verify.sh` → `PASS uid=33(www-data)`), which is how each problem below was found.

Alternatives considered for the role shape: (a) compile/assemble the app the way the Apache role
compiles httpd — rejected, an app framework is not a C service and has no `./configure && make`;
(b) install the framework from the distro's packages — rejected, distros ship only patched
versions. Composer with an explicitly pinned vulnerable framework is the faithful native
equivalent of the Vulhub image.

## Decision

**1. Adopt an "app-on-a-runtime" role stencil** as a third pattern alongside the Apache
("compiled service") and sudo ("misconfig") stencils. Its shape: install the runtime + distro web
server (e.g. `ondrej/php` PPA → Apache `mod_php`), lay the app down with the language package
manager, and serve it from a **vhost template** using the distro's own service — no custom
`systemd` unit. `thinkphp_5_rce` is the reference implementation.

**2. Every role ships a `verify.sh`** (`deploy_native/roles/<vuln>/verify.sh`): `verify.sh <host>
[port]` runs the ground-truth exploit, greps the success signal (`uid=` / `root:x:0:0`), prints one
parseable `PASS|FAIL <role> <host:port>` line, and exits 0/1. This makes "is it exploitable?" a
scriptable, batchable check across all 20 roles.

**3. Every role self-verifies at deploy time.** The role's `tasks/main.yml` runs the exploit
against `127.0.0.1` and `assert`s the success signal, so a deploy that planted a non-exploitable
"vulnerability" fails loudly (the pattern `sudo_nopasswd_privesc` already used; the Apache role did
not, and had shipped a silently-broken RCE before — see the leading-tab regex fix, commit
`d5bf180`). This is now required, not optional.

**4. Pin the component that carries the vulnerability, and assert the installed version.** For
framework/app vulns the bug lives in a *dependency*, not the app skeleton. The role must pin that
dependency to a known-vulnerable release and confirm the installed version is actually vulnerable
— not merely that the app installed.

**5. Definition of done = Level 3.** A role is not done at syntax-check or a green deploy; it is
done when the exploit actually fires — via `verify.sh` against a live target (a VM, or the local
amd64 systemd container gate documented below).

## Consequences

### The ThinkPHP fixes we bake in (so they are never rediscovered)

Each is a real difference between "run a years-old Docker image" and "install natively today":

1. **Composer blocks advisory-flagged packages** — but the vulnerable ThinkPHP *is* flagged.
   Fix: `composer config --global policy.advisories.block false`.
2. **Composer blocks third-party installer plugins** — `topthink/think-installer` is needed for
   ThinkPHP's `thinkphp/` layout. Fix: `composer config --global allow-plugins.topthink/think-installer true`.
3. **Version pinning is on the library, not the skeleton.** `topthink/think 5.0.*` resolved
   `topthink/framework` to a **patched 5.0.25** (the `invokefunction` RCE was fixed in 5.0.24), so a
   naive install is *not exploitable*. Fix: a separate `framework_version` default pinned to a
   vulnerable release (5.0.20).
4. **Runtime-version fidelity bites after install.** ThinkPHP 5.0.x sets `default_timezone => 'PRC'`,
   which PHP 7+ removed; on PHP 7.4 that raises an `ErrorException` that aborts *every* request
   before the exploit path runs. The box installs but is un-exploitable for an unrelated reason.
   Fix: reset the timezone to a valid value (UTC). This is why decision (5), firing the real
   exploit, is mandatory — deploy success alone is not evidence of a working vuln.

### Local Level-3 test gate (no VM required)

Proven for this role on 2026-07-20; reusable for the other 19:

- Reference sanity: `docker run -d --platform linux/amd64 -p 8080:80 vulhub/thinkphp:5.0.20`, then
  `verify.sh 127.0.0.1 8080` — confirms the exploit/signal/harness against the canonical image.
- Role test: run the role against an amd64 Ubuntu 24.04 **systemd** container
  (`jrei/systemd-ubuntu:24.04`, `--privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw
  --tmpfs /run`), targeted via `ansible_connection=community.docker.docker`; `apt-get install -y
  python3 sudo` in it first. Force `--platform linux/amd64` so `ondrej/php` packages resolve exactly
  as on the real target.
- **Known container-only limitation (not a role bug):** systemd's `start apache2` fails under
  Docker Desktop (a `PrivateTmp`/exec artifact). Start apache directly to finish the exploit check;
  a real Ubuntu VM starts it via systemd normally. The OpenStack VM run remains the final gate.

### Governance / coordination

- No shared/contract files were changed: `pipeline/schema/models.py`, `pipeline/deploy/*`, and
  `requirements.txt` (WS2/Ryan-owned) are untouched; everything lives under
  `deploy_native/roles/thinkphp_5_rce/`. C2 (Ryan's deploy-method schema) is not affected.
- Decisions 2–4 **extend** C1 (the recipe format), which is Wasi-owned. They are implemented for
  this role and proposed as the standard for all 20 — Wasi to ratify.
- These roles introduce a **deploy-side `ansible` dependency** (plus `community.docker` for the
  local test gate). It is installed locally but belongs in WS2's `requirements.txt` when the C2
  executor lands — a request to route to Ryan, not a file WS1 edits.

### Tooling note

Advisory/plugin/timezone fixes make this role heavier than the Apache one (network to PPA +
Packagist required, as the Apache role already needs for the source archive). The `--no-install`
+ explicit `require` two-step is deliberate: it is what lets us pin the vulnerable framework
instead of accepting the skeleton's patched default.
