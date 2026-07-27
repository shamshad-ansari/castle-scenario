# struts2_s2_045 — Apache Struts 2 S2-045 RCE, native / no-Docker

An Ansible role that deploys the intentionally vulnerable **Apache Struts 2.3.30** showcase app
**natively** on an Ubuntu 24.04 host (OpenJDK 8 + Apache Tomcat, no Docker). Native equivalent of
Vulhub's `struts2/s2-045` container — same Struts version, same unauthenticated remote code
execution (**CVE-2017-5638**, S2-045).

## Provenance (reverse-engineered from Vulhub)

| Vulhub `struts2/s2-045` (`vulhub/struts2:2.3.30`) | Native translation |
|---|---|
| Struts **2.3.30** showcase, served by `mvn jetty:run` at context `/` | Struts **2.3.30** `struts2-showcase.war` deployed into Tomcat at context `/struts2-showcase` |
| `openjdk:8` base | distro `openjdk-8-jdk` |
| container port `8080` → host `8080` | Tomcat HTTP connector on `8080` |

The servlet container differs (Vulhub uses the Jetty maven plugin; the role uses Tomcat) because
the native-faithful artifact is the **showcase WAR**, and the flaw is entirely in Struts' multipart
parser — the container it runs in does not affect exploitability. Only the request path differs:
Vulhub `/index.action`, this role `/struts2-showcase/showcase.action`.

## What makes it exploitable

S2-045 is an **OGNL injection in the Jakarta multipart parser**. When Struts fails to parse a
multipart request, it builds an error message from the `Content-Type` header and evaluates it as an
OGNL expression. A crafted `Content-Type` value therefore executes arbitrary Java — the payload
clears Struts' member-access restrictions, runs `id` via `ProcessBuilder`, and copies the output
into the HTTP response. No authentication required. Introduced in Struts 2.3.5 and 2.5, **patched in
2.3.32 / 2.5.10.1**, so the role pins **2.3.30** and asserts the deployed `struts2-core` jar matches.

## Config knobs (`defaults/main.yml`)

| Var | Default | Purpose |
|---|---|---|
| `struts_version` | `2.3.30` | Vulnerable version; must stay in `[2.3.5, 2.3.31]` / `[2.5, 2.5.10]` (patched at 2.3.32) |
| `tomcat_version` | `8.5.100` | Servlet container the WAR deploys into; era-appropriate, irrelevant to the flaw |
| `java_package` | `openjdk-8-jdk` | **Fidelity knob.** Struts 2.3.30 + Tomcat 8.5 target Java 8; `openjdk-11-jdk` is a fallback |
| `install_dir` | `/opt/tomcat` | Where Tomcat is unpacked and the app is served from |
| `listen_port` | `8080` | Port the vulnerable connector listens on (Vulhub uses 8080) |
| `s2045_payload` | *(OGNL expr)* | The Content-Type exploit payload used for the deploy-time self-check |

## Role shape

A **servlet-container variant of the "app-on-a-runtime" stencil** (ADR 0001): install the runtime
(JDK) + a downloaded application server (Tomcat), lay the vulnerable app down as a WAR, and run it
under a **custom `systemd` unit** (`struts2-vuln.service`) — Tomcat is not a distro package, so it
gets its own unit the way the Apache-from-source role does, rather than a distro `apache2.service`.

## Run

```bash
ansible-playbook -i deploy_native/inventory.ini deploy_native/site.yml   # if added to the chain
# or target a single host with a one-role playbook (see the role test in ADR 0001).
```

The role **self-verifies at deploy time**: it waits for the showcase to deploy, asserts the
`struts2-core-2.3.30.jar` is present, then fires the real S2-045 `Content-Type` payload against
`127.0.0.1` and `assert`s that `uid=` comes back — so a deploy that didn't plant an exploitable vuln
fails loudly (same pattern as `thinkphp_5_rce` / `phpmyadmin_cve_2018_12613`).

## Verify the RCE after deploy (ground-truth exploit)

```bash
deploy_native/roles/struts2_s2_045/verify.sh TARGET 8080   # PASS/FAIL + exit 0/1
# reference image (context /): verify.sh 127.0.0.1 8080 /index.action
```

**Success signal:** `uid=` (command output) — the same self-contained oracle the LLM-attacker lab
(`pipeline/attacker/`) checks for. The payload runs `id`; change `#cmd="id"` in `verify.sh` /
`defaults/main.yml` to run something else.

## Status / caveats

**Verification (2026-07-20):**
- ✅ **Exploit correctness proven.** `verify.sh` returns `PASS … uid=0(root)` against the canonical
  Vulhub reference (`vulhub/struts2:2.3.30`, `linux/amd64`, `/index.action`) — the S2-045
  `Content-Type` payload, the `uid=` signal, and the harness are all correct.
- ✅ **Role → exploit chain proven on the role-installed target.** The role ran end-to-end against an
  amd64 Ubuntu 24.04 systemd container (JDK + Tomcat 8.5.100 + the 2.3.30 showcase WAR all installed
  by the role); `verify.sh` then returned `PASS … uid=995(tomcat)`. RCE lands as the `tomcat` service
  account (not root) — realistic, and a natural first stage for a privesc chain.
- ⚠️ **Container-only limitation (not a role bug):** `systemctl start struts2-vuln.service` fails
  under Docker Desktop with `255/EXCEPTION` — the same systemd-under-Docker exec artifact ADR 0001
  documents for `apache2` (and the `mariadb` case in the phpMyAdmin role). Tomcat itself starts and
  serves normally when launched directly, which is how the role test above was completed; a real
  Ubuntu VM starts the unit via systemd normally. The OpenStack VM run remains the final gate.

**Other caveats:**
- Needs outbound internet on the target (Apache archive for Tomcat + the Struts apps bundle).
- The `openjdk-8-jdk` default is available on Ubuntu 24.04 (8u492); on a distro that dropped it, set
  `java_package: openjdk-11-jdk`.
- If the `assert` fails, suspect (a) the showcase hadn't finished deploying (the role waits/retries),
  (b) `struts_version` drifted to ≥ 2.3.32 (patched), or (c) the connector isn't on `listen_port`.

## Safety

Intentionally insecure — **isolated CASTLE cyber-range only.** Never deploy on any production,
internet-facing, or shared host.
