# CASTLE Scenario Pipeline — How It Works

_A narrative walkthrough of the system: the agents, the mechanisms, the decisions we made,
and why. Written to be read start-to-finish by someone new to the project._

---

## 1. What the system is

The pipeline turns a **natural-language request** into a **validated, reproducible cyber-range
scenario**. A request like

> "Create a medium-complexity scenario with Active Directory, 2 software zero-days, requiring
> lateral movement through 3 subnets."

becomes a concrete machine-readable scenario (topology, hosts, services, real vulnerabilities,
step-by-step attack paths) that is then **deployed** onto an emulated network and **proven** to
actually work by running the real exploits against the live deployment. Only scenarios that pass
that proof are written to the corpus.

We are building **purple-team infrastructure** — the machine that produces and *proves*
scenarios. We are not building the attacking or defending agents themselves. The **validated
corpus is the research output**; it can later seed training exercises and benchmarks.

The pipeline is a **closed loop of three stages**:

```
 Human request
      ▼
┌──────────────────────┐  Scenario (one machine-readable contract)
│ Scenario Creation    │───────────────────────────────────────────┐
│ Agent   (Stage 1)    │  topology · assets · vulns · attack paths  │
│ — an LLM             │                                            ▼
└──────────────────────┘                          ┌──────────────────────┐
      ▲                                            │ Deployment Agent      │  Heat + cloud-init
      │ feedback (revise & regenerate)             │ (Stage 2)             │  → OpenStack / local
      │                                            │ — deterministic code  │
      │                                            └──────────────────────┘
      │                                                        │ live deployment + manifest
      │                                            ┌──────────────────────┐
      └────────────────────────────────────────────│ Evaluation Agent      │  reproduce the attack
              invalid → feedback back to Stage 1    │ (Stage 3)             │  on the live network
                                                    │ — code + tools        │
                                                    └──────────────────────┘
                                                                │ valid
                                                                ▼
                                                     ValidatedScenario → Corpus
```

The linchpin is a **single contract** — the Pydantic `Scenario` object
(`pipeline/schema/models.py`). Every stage reads and writes that one object, so the stages stay
decoupled and each can be tested in isolation.

An important design split runs through the whole system:

| Stage | Job | LLM or code? |
|---|---|---|
| **Scenario Creation** | NL request → abstract, infra-agnostic spec | **LLM** (Claude Opus) |
| **Deployment** | spec → concrete castle-vm artifacts + live stack | **deterministic code** |
| **Evaluation** | reachability scan + run each exploit + prove the chain | **code + external tools** |

The LLM is good at deciding *what* scenario should exist. It is not trusted with exact
OpenStack/Heat correctness or with the claim "this actually works" — those must be deterministic
and debuggable, so they are ordinary code.

---

## 2. The agents and their mechanisms

### 2.1 Scenario Creation Agent (Stage 1, the only LLM)

File: `pipeline/agents/scenario_creation.py`. Model: `claude-opus-4-8`.

It runs in four steps:

1. **Parse the request** into four structured "knobs" (`ScenarioRequest`): difficulty, asset
   types, vulnerability counts (including the zero-day / known-CVE split), and required attacker
   behavior (lateral movement, how many subnets to cross). This step uses the Anthropic
   **structured-outputs API** (`messages.parse`) because the request shape is small and fixed.

2. **Retrieve candidate vulnerabilities** from the Vulnerability-Module Library. This is
   **deterministic Python** (`rank_records` in `pipeline/modules/base.py`), not the LLM. It maps
   the requested asset types to retrieval terms, scores every module by term overlap, and hands
   the agent a small, relevant candidate slice. Two reasons: the model then selects *real*
   modules by `module_id` rather than inventing vulnerabilities, and the candidate set stays
   small enough to fit in context.

3. **Generate the full scenario** as JSON. The full `Scenario` schema is too large for the API's
   strict structured-output grammar compiler, so we ask for raw JSON and validate it
   **client-side** with `Scenario.model_validate_json`. A small internal retry budget repairs
   JSON-decode / schema errors.

4. **Self-correct against the contract.** `validate_scenario` (`pipeline/validate.py`) is a
   static checker: referential integrity, exact request counts, catalog membership, and — the
   important part — whether the attack paths actually *realize* the requested behavior and chain
   correctly. Any problems are fed back to the model and it regenerates, up to a bounded number
   of attempts.

The system prompt forces the model to work inside closed catalogs: it must parameterize **one of
the provided base templates** (it cannot invent topologies), use only the provided subnets,
roles, images, and flavors, and draw every vulnerability from the provided candidate
`module_id`s. It also enforces deploy-time correctness rules the model would otherwise get wrong
— matching a host's flavor disk to its image size, and matching a host's roles to its image's OS
family (Windows roles need a Windows image, opnsense roles need the opnsense image).

**The same `feedback` channel closes the outer loop.** When the Evaluation Agent fails a
scenario, its feedback strings are passed straight back into
`ScenarioCreationAgent.create(request, feedback=[...])`, and the agent regenerates with those
findings in front of it. Contract-repair feedback and live-evaluation feedback flow through the
exact same seam.

### 2.2 Deployment Agent (Stage 2, deterministic)

Files: `pipeline/deploy/`. This is **pure code, no LLM.** It is a translator: it takes the
abstract `Scenario` and writes the concrete artifacts castle-vm consumes —

- a **Heat template** (`Config/heat/<name>.yaml`) via `to_heat_dict`, which converts our
  array-shaped topology back into the `hosts: {name: {...}}` map shape Heat wants;
- **`gradle.properties`** selecting the template and cloud-config;
- **per-module deploy artifacts** (see cloud-init below);
- a **deployment manifest** — the hand-off object that records the stack name, the host list, and
  (after a live deploy) each host's floating IP / internal IP / port map. The Evaluation Agent
  reads only this manifest.

The Deployment Agent itself never talks to OpenStack — writing files and calling the cloud are
deliberately separate. The live half is `pipeline/deploy/openstack.py`, which wraps castle-vm's
`configure-vms.py` to actually build the stack and then fills the manifest's address
placeholders.

There are **two deploy backends** behind the same manifest:

- **Live OpenStack** (`openstack.py`) — drives `configure-vms.py --deploy --provision` on the
  real range.
- **Local docker-compose** (`local.py`) — brings the scenario's Vulhub modules up on *this
  machine* with `docker compose up`, each on a dynamic `127.0.0.1` port. No OpenStack, no Heat,
  no API key. This is the fast way to run and check the whole loop while iterating.

### 2.3 Evaluation Agent (Stage 3, code + external tools)

Files: `pipeline/evaluate/`. This is the stage that turns "valid" from a static claim into a real
one. It mirrors castle-vm's **discover → dispatch → collect** flow:

1. **Discover (infra validation).** An **nmap** pass over the manifest: every asset's host must be
   up and every service port reachable. A host that is down or a port that never answers is a
   deployment failure, reported as feedback.

2. **Dispatch (attack-path validation).** For each attack step that exploits a vulnerability, run
   the module's `ground_truth_exploit` command under the **determinism policy** (§7) and PASS the
   step only when the module's `success_signal` is observed in the output — never on exit code
   alone.

3. **Collect (chaining + objective).** This is the genuinely novel part. Each step's exploit
   *grants* capability tokens; a later step is only allowed to run if its *required* tokens are
   already in the attacker-state set accumulated from prior **observed** successes. The path
   passes only if the chain holds end-to-end and reaches the objective tokens. This proves step N
   actually *enables* step N+1 — which the old static validator could only fake.
Okay 
The external I/O — the nmap probe (`ReachabilityProbe`), the exploit runner (`ExploitRunner`),
and the pivot router (`PivotRouter`) — sit behind injectable interfaces, so the whole agent runs
offline against mocks in unit tests and live against the real deployment for the actual proof.

The Evaluation Agent needs **no Anthropic API key** — it is pure tooling.

---

## 3. Why we had to update castle-vm

castle-vm is the existing OpenStack range framework (Heat templates + ~40 Ansible provisioning
roles + a gradle deploy flow). We deliberately reuse it rather than reimplement OpenStack logic.
But to plant our vulnerabilities we needed one thing it did not pass through: **cloud-init
`user_data`**.

Our chosen mechanism for standing up a Vulhub vulnerability is to hand each foothold VM a boot
script (Nova `user_data`, format `RAW`) that brings the vulnerable service up *inside the VM
during its own boot*. For that to work, castle-vm's Heat layer has to accept a per-host
`user_data` field and pass it through unchanged to `OS::Nova::Server`. So we made a small,
one-branch change to castle-vm: **`user_data` passthrough** from the Heat `hosts` stanza to the
Nova server resource. That is the core castle-vm modification — minimal and surgical, so we did
not fork the framework.

We also had to design around, rather than change, two castle-vm behaviors:

- **`configure-vms.py` has no network-number option** — it derives the subnet network number from
  the trailing digits of the project name. So the project name must end in a digit (1–254); we
  check this up front and fail fast with a clear message instead of letting gradle die deep in the
  run.
- **castle-vm's own `docker` role cannot plant our services on the OpenStack path** (see §4). We
  supersede it with cloud-init and tolerate its failure, rather than trying to fix a role whose
  input only the docker-compose *cluster* backend ever produces.

---

## 4. Why SSHing into / seeding the deployed VMs was problematic

The first working approach to planting a service was a **post-deploy SSH seeder**
(`pipeline/deploy/seeding.py`): after the stack was Active, SSH into each host that carries a
Vulhub module and run, on the host, `git sparse-checkout the one Vulhub dir → docker compose up
-d → wait for the port`.

It worked once, but it is **fragile**, for several reasons:

1. **It re-implements post-boot provisioning by hand, from the outside.** After the stack, the
   seeder has to: resolve each host's floating IP from OpenStack, `ProxyJump` through a bastion to
   reach internal hosts that have no floating IP, pipe a `bash -s` script over SSH, and poll the
   port. That is a long chain of preconditions (right SSH key, right user, bastion reachable,
   internal IP resolved correctly), and any link breaking fails the seed.

2. **castle-vm's docker role can't do it either.** Its `copy_docker_compose_file` task consumes a
   `compose.yml` that only the docker-compose *cluster* backend ever generates, so on OpenStack
   VMs the role dies with a `FileNotFoundError` and never runs `docker compose up`. So the seeder
   existed precisely to cover a gap castle-vm couldn't fill on this path.

3. **The floating-IP resolution is subtle on our cloud.** The kw lab is entirely RFC1918 — the
   floating network itself lives in `10.0.0.0/8` — so a "floating IP = the non-private address"
   heuristic misclassifies everything. We had to cross-reference `openstack floating ip list` to
   tell floating from fixed. (A naive heuristic caused real failures.)

4. **The Windows/AD half blocks the whole deploy anyway.** The Active-Directory hosts stall at
   `wait-for-hosts` (a 30-minute SSH timeout) because Windows SSH-key priming isn't wired for our
   topology — so an out-of-band seeder that only runs *after* a successful deploy never even gets
   a chance on AD scenarios.

### The alternative we took: cloud-init

Instead of provisioning a VM from the outside after the stack, we provision it **from the inside,
during boot**. The Deployment Agent emits a cloud-init `user_data` boot script per Vulhub foothold
host (`pipeline/deploy/cloudinit.py`); castle-vm passes it through to Nova; the vulnerable service
comes up as part of stack boot, **with no external control channel to break**. This removes the
entire class of SSH-route preconditions.

Crucially, **the boot script is the exact same recipe the SSH seeder used** — sparse-clone the one
Vulhub directory, `docker compose up -d`, wait for the port. That recipe lives in one function
(`vulhub_compose_script`) that both the cloud-init path and the seeder call, so the bash is
authored once and both mechanisms plant identical services; only *where the script runs* changes
(the VM's own boot vs. an SSH session). The SSH seeder is kept as a `--seed` fallback for manual
debugging (e.g. repairing a host whose cloud-init failed) but is off by default so the two paths
never double-plant a port.

For iterating quickly we also built the **local docker-compose backend** (`pipeline/deploy/local.py`),
which runs the same `docker compose up` on the pipeline host itself and points the Evaluation
Agent at `127.0.0.1`. Same recipe again — no OpenStack, no Windows priming, just the Vulhub
portion of a scenario.

### castle-vm constraints that shaped all of this

- **Domain join breaks container DNS.** When castle-vm joins a Linux host to the AD domain it
  rewrites the host's DNS resolvers to the AD DCs only, which don't forward upstream, and Docker
  copies that resolver into new containers — so any container needing a deploy-time `apt`/`pull`
  silently breaks. **Rule:** a host is `domain_joined` **XOR** `runs_containers`, never both. Linux
  foothold hosts run Vulhub containers and are not domain-joined; Windows/AD targets are
  domain-joined and run no containers. The Deployment Agent enforces this as an invariant.
- **Deployed hosts have no internet egress** (except where our current cloud does allow the
  on-host clone). Where they don't, generated composes must reference pre-loaded image tags — no
  `build:` stanzas, no floating tags — and images are pre-baked via `docker save` / `docker image
  load`.

---

## 5. What Vulhub is and how it solved our problem

**Vulhub** (`github.com/vulhub/vulhub`) is an open collection of **Docker-based vulnerable
services** — one directory per vulnerability, each containing a `docker-compose.yml` that stands
up a deliberately vulnerable service (Apache 2.4.49 / CVE-2021-41773, Log4Shell, a vulnerable
Jenkins, Redis misconfig, Spring4Shell, …), and each with a documented exploitation procedure.

Vulhub fits our needs almost perfectly, and it replaced the previous vulnerability source
(**CyberGym**), which we dropped. CyberGym's unit of "vulnerability" is a **memory-safety crash in
a compiled C/C++ library**, proven by feeding bytes to a fuzz harness and watching a sanitizer.
castle-vm's unit is a **network-exploitable service / CVE / AD misconfiguration**, proven by a
scripted remote exploit. They don't compose: turning one CyberGym bug into a deployable
network-reachable vulnerability would mean recompiling the exact commit, wrapping it in a network
service, and writing a remote PoC *per bug* — and it would still contribute nothing to the
**multi-host lateral-movement chaining** that is the entire point of our scenarios.

Vulhub solves this because:

- **One vulnerability per container, self-contained.** That atomicity is exactly our module model
  — a module is one atomic, deployable, exploitable vulnerability. Scenario complexity comes from
  *composing and chaining many atomic modules across hosts*, not from any one module being complex.
- **It's already a `docker compose up`.** castle-vm can already run containers on a host, and our
  cloud-init / local backends are literally "sparse-clone the one Vulhub dir, `docker compose up`,
  wait for the port." No custom image build, no bespoke packaging.
- **Each vuln ships an exploitation procedure**, which becomes our ground-truth exploit — the
  thing the Evaluation Agent runs to *prove* the vulnerability, not just assert it exists.

Vulnerabilities live in the **Vulnerability-Module Library** (`pipeline/modules/`), the pipeline's
*input* source. Each record (`ModuleRecord`) carries a `module_id`, service/port, CVE/CWE, a
`deploy_method` (one of `vulhub`, `castle_role`, `image_version`), a `ground_truth_exploit`
command template, a `success_signal`, and the `grants`/`requires` capability tokens. The bundled
seed (`modules/seed/modules.jsonl`) has **8 modules** — Vulhub web/mail/CI services plus native
castle-vm roles for the AD half (LLMNR/Responder, ADCS ESC1, DCSync).

> **Naming:** `pipeline/modules/` is the *input* library; `pipeline/corpus/` is the *output* store
> of **validated** scenarios. "Corpus" refers only to the validated output.

---

## 6. How the loop works, and what external tools the Evaluation Agent uses

### The loop end to end

```
Creation Agent  →  Scenario (JSON)
Deployment Agent →  Heat + cloud-init + manifest  →  live stack (OpenStack or local docker)
Evaluation Agent →  nmap reachability + run each ground_truth_exploit + prove the chain
        │
        ├── PASS  →  write the validated bundle to the corpus
        └── FAIL  →  feedback strings  →  back into Creation Agent (revise & regenerate)
```

Two backends run this loop today:

- **Local docker-compose loop** (`python -m pipeline.run_local --scenario ... --evaluate`) — the
  OpenStack-free fast path. Verified end-to-end on the Mac; it resolves the earlier "service never
  planted" blocker for the Linux/container half of scenarios.
- **Live OpenStack loop** (`python -m pipeline.run_deploy --scenario ... --live`, then
  `run_evaluate`). The first live create→deploy→evaluate closure on the kw range passed its
  foothold; the linux-pivot loop (two legs, foothold + pivot) has since passed both live and
  locally.

The **manifest** is the sole hand-off between deploy and evaluate: whichever backend deployed the
stack writes host addresses (floating IP, internal IP, per-host `port_map`, and any `pivot`
foothold) into the manifest, and the Evaluation Agent reads only that — it is transport-agnostic,
so the same agent code validates a local docker stack and a live OpenStack stack.

### The external tools the Evaluation Agent drives

- **nmap** (`NmapProbe` in `pipeline/evaluate/runners.py`):
  - host discovery — `nmap -sn` — "is the host up?"
  - service scan — `nmap -Pn -sV -p <port> -oG -` — parses grepable output for a single port's
    open/closed state, service name, and banner. Used both for the reachability pass and as the
    readiness gate before each exploit attempt.
- **The module's `ground_truth_exploit` command** (`SubprocessExploitRunner`): the agent
  substitutes `{host}`/`{port}` into the template and runs it in a shell. Success is decided by
  matching the module's `success_signal` against the output (a conservative token-substring
  matcher by default; production passes a precise per-module matcher), **never** by exit code.
  Some steps invoke tools that live on an attacker host — e.g. `certipy` (ADCS ESC1),
  `responder` (LLMNR capture), `impacket-secretsdump` (DCSync). The runnable Vulhub modules
  (Apache, Jenkins) use self-contained exploit commands that need only `{host}`/`{port}`.
- **SSH port-forwarding for pivots** (`SSHPivotRouter` in `pipeline/evaluate/pivot.py`): an
  internal host has no floating IP — like a real attacker, the evaluator can't touch it until it
  owns a foothold that can. The router opens `ssh -N -L 127.0.0.1:<local>:<internal_ip>:<port>
  <user>@<foothold>` through the foothold named by the host's manifest `pivot` entry, so the
  probe and exploit runner transparently target `127.0.0.1:<local>`. The tooling stays on the
  evaluator machine — nothing is installed on the foothold. Forwards are opened lazily per
  `(host, port)` and torn down on close.

---

## 7. How we handled the non-determinism of LLMs

An LLM is non-deterministic and will happily produce plausible-but-wrong output. The whole
architecture is arranged so that the LLM's freedom is *fenced in* and every consequential claim is
checked by deterministic code. Concretely:

1. **The LLM only appears in Stage 1.** Deployment and Evaluation are ordinary code. The exact
   Heat/OpenStack translation and the "does it actually work" proof are never left to a model.

2. **The LLM chooses from closed catalogs, it does not invent.** It must parameterize one of the
   provided **base templates**, use only the provided subnets/roles/images/flavors, and pick every
   vulnerability from a **candidate `module_id` list**. Retrieval and ranking of those candidates
   is deterministic Python, not the model. So the model can't hallucinate a topology, a role, or a
   vulnerability that doesn't exist.

3. **Structured output where it's small; client-side validation where it's big.** Request parsing
   uses the structured-outputs API. The full scenario is generated as JSON and validated
   client-side with Pydantic (`Scenario.model_validate_json`), with a small internal repair budget
   for malformed JSON.

4. **A static contract checker + bounded repair loop.** `validate_scenario` checks referential
   integrity, exact request counts, catalog membership, and whether the attack paths realize the
   requested behavior and chain correctly. Failures are fed back and the model regenerates, up to a
   fixed attempt budget. A scenario only leaves Stage 1 when it is contract-valid.

5. **The `runnable` gate.** By default the agent is only offered — and only accepts — modules
   proven deployable **and** self-contained-exploitable in the current environment
   (`ModuleRecord.runnable`). So **every** generated scenario can actually be stood up and
   evaluated. (Of the 8 seed modules, 2 are runnable today; the AD `castle_role` modules are
   library-valid but blocked on Windows priming, so they're excluded by default.) Contract-valid ≠
   runnable is an intentional distinction.

6. **The capability-token chaining model.** Chaining isn't free text the model can fudge — it's a
   small **closed vocabulary** of tokens (`network_reachable`, `user_shell_on:<asset>`,
   `local_admin_on:<asset>`, `domain_user_creds`, `cert_enrollment`, `domain_admin`, …). Each
   step's `grants` are added to an attacker-state set; a step is allowed only if its `requires` ⊆
   the current state. Both the static validator and the live Evaluation Agent enforce this, so a
   "broken chain" is caught mechanically rather than trusted from the model's prose.

7. **The Evaluation Agent trusts observation, not the model's story.** A step passes only when the
   module's `success_signal` is *seen in real output*, never on exit code and never on the model's
   assertion that it worked. The determinism policy adds a **readiness gate + bounded retry with
   backoff** before concluding failure — nmap-confirming the port is open first, so a startup
   *race* is distinguished from genuine non-exploitability, and a transient timing blip doesn't
   masquerade as a broken scenario. Only deterministic exploits are admitted to the library (no
   brute-force / timing / credential-spray), and the design calls for two consecutive PASS runs
   before a scenario is written to the corpus.

The net effect: the model proposes; deterministic code disposes. Anything the model gets wrong is
either rejected at the contract gate, excluded by the runnable gate, or exposed as a FAIL by the
live evaluation — and in every case the failure becomes structured feedback that flows back into
the next generation attempt.

---

## 8. Key decisions, collected

| Decision | Why |
|---|---|
| Drop CyberGym; source vulns from Vulhub + castle-vm playbooks | CyberGym's memory-crash-in-a-library unit doesn't compose into network-exploitable, chainable scenarios. |
| Deployment Agent is deterministic code, not an LLM | Heat/OpenStack correctness must be reproducible and debuggable. |
| Plant services via **cloud-init `user_data`**, not post-deploy SSH | Cloud-init runs inside the VM at boot with no external control channel — removes the whole class of SSH-route preconditions the seeder depended on. |
| Add `user_data` passthrough to castle-vm (the one framework change) | Needed to get the boot script from the Heat `hosts` stanza to Nova. |
| Keep the SSH seeder as an off-by-default `--seed` fallback | Same recipe as cloud-init; useful to repair a host whose cloud-init failed, without a full redeploy. |
| Local docker-compose backend behind the same manifest | Fast, OpenStack-free way to run and check the entire loop; unblocks the Linux/container half. |
| `domain_joined` XOR `runs_containers` invariant | Domain join rewrites container DNS to non-forwarding AD DCs, silently breaking any container that pulls at deploy time. |
| Capability-token chaining (closed enum, growing state set) | Mechanically proves step N enables step N+1 — the novel contribution the old static validator only faked. |
| "Zero-day" = unknown to the player (`disclosed: false`), always a real CVE internally | Keeps the "software zero-days" knob meaningful without discovering novel bugs. |
| Assert on `success_signal`, gate on readiness + bounded retry | Distinguishes startup races from real non-exploitability; makes "valid" a real, deterministic claim. |
| `runnable` gate on modules offered to the agent | Guarantees every generated scenario can actually be deployed and evaluated. |

---

_This document reflects the implementation in `pipeline/` as of the current branch. The original
planning rationale lives in `PLAN.md`; the earlier PI-facing snapshot is `tmp/PI_SUMMARY.md`._



In this pipeline, the manifest (usually deployment_manifest.json) is the single hand-off object between the Deployment Agent (Stage 2) and the Evaluation Agent (Stage 3). It's a plain JSON dict that describes what got deployed and how to reach it.

Why it exists

The three stages are deliberately decoupled — each reads/writes one object and doesn't call the others directly. The Deployment Agent writes files and (on --live) drives castle-vm; the Evaluation Agent knows nothing about how the stack came up. The manifest is the contract between them: whoever deployed the stack records the reachability facts, and the evaluator reads only the manifest. That's what makes the Evaluation Agent transport-agnostic — the same evaluator code validates a local docker stack and a live OpenStack stack, because both backends write the same manifest shape.

What's in it

Roughly:

{
  "stack_name": "kw-castle19",
  "base_template": "apache_to_domain_admin",   // locates Config/heat/<base>.yaml
  "cloud_config": "vandy-kw",                    // castle-vm image_map / flavor_map
  "module_artifacts": [                          // one per placed vulnerability
    { "host": "web1", "module_id": "vulhub:apache:cve-2021-41773",
      "kind": "vulhub", "vulhub_dir": "httpd/CVE-2021-41773" }
  ],
  "hosts": {
    "web1": { "floating_ip": "10.101.1.42" },    // externally reachable foothold
    "app1": { "internal_ip": "10.0.5.7",         // internal host, no floating IP
              "pivot": "web1" }                   // reach it *through* web1
  }
}

How each field gets used

- base_template / cloud_config — the live deployer (openstack.py) uses these to locate the staged Heat template and the cloud-config JSON to feed configure-vms.py.
- module_artifacts — the list of kind == "vulhub" entries the deploy backends iterate over: local.py runs docker compose up for each; seeding.py (the SSH fallback) or cloud-init plants each on its host.
- hosts[*].floating_ip — the address the Evaluation Agent's nmap probe and exploit runner target directly. Written back by whichever backend deployed: openstack.py resolves it from openstack floating ip list; local.py writes 127.0.0.1.
- hosts[*].internal_ip + pivot — for a host with no floating IP, these tell the SSHPivotRouter to open ssh -L 127.0.0.1:<local>:<internal_ip>:<port> through the named foothold — the attacker-realistic way to reach an internal segment.
- hosts[*].port_map — {container_port: published_port}, written by the local backend when docker assigns a dynamic host port (so two Vulhub composes don't collide on 8080). The evaluator probes the actual bound port, not the declared one.

The lifecycle

1. Deployment Agent writes the manifest with hosts and module artifacts, but floating-IP fields are placeholders (it never touches OpenStack).
2. The backend (openstack.py live, or local.py) deploys the stack and fills in the addresses — floating IP, internal IP, port map — writing them back into the same file.
3. Evaluation Agent reads the finished manifest (evaluate(scenario, manifest)) to know where every host and service actually lives, then runs its reachability scan and exploits against those addresses.

So: the Scenario says what should exist (abstract, infra-agnostic); the manifest says what was actually deployed and how to reach it (concrete, address-level).



The Evaluation Agent takes the manifest as a plain dict argument — EvaluationAgent.evaluate(scenario, manifest) — and reads exactly four things out of it. It never re-parses Heat or calls OpenStack; the manifest is its entire view of "what was deployed and where." Here's the walkthrough, grounded in pipeline/evaluate/agent.py.

1. Host addresses — _addresses(scenario, manifest)

The first thing evaluate() does is build a host name → address map:

for host in {h.name for h in scenario.topology.hosts}:
    entry = manifest["hosts"].get(host)
    addresses[host] = (entry.get("floating_ip") if entry else None) or host

So for each host in the scenario's topology, it looks up manifest["hosts"][host]["floating_ip"]. If the manifest carries a floating IP (a live OpenStack address, or 127.0.0.1 from the local backend), that becomes the address nmap and the exploit runner target. If there's no floating IP, it falls back to the bare hostname (an internal host reached via a pivot — see #4).

2. Port remaps — _port_maps(manifest)

It then reads each host's port_map:

raw = manifest["hosts"][host].get("port_map")   # {"8080": 49213, ...}

This exists because the local docker-compose backend republishes each Vulhub service on a dynamic host port (so two composes don't collide on 8080) and records the mapping. The agent uses it in _port() so it probes/exploits the port docker actually bound, not the declared one. On the OpenStack path this key is absent and the declared port is used as-is.

3. Stack name — for the result

Minor: manifest.get("stack_name") is copied into the ValidationResult.deployed_stack field so the report names what was evaluated.

4. Pivot routing — SSHPivotRouter.from_manifest(manifest, ...)

For internal hosts with no floating IP, the router is built from the manifest. from_manifest scans manifest["hosts"] for entries that carry both a pivot (naming a foothold) and an internal_ip, and where that foothold host itself has a resolved floating_ip:

foothold   = entry.get("pivot")          # e.g. "web1"
internal_ip = entry.get("internal_ip")   # e.g. "10.0.5.7"
foothold_addr = hosts[foothold].get("floating_ip")

From those three facts it knows to open ssh -L 127.0.0.1:<local>:<internal_ip>:<port> through the foothold's floating IP. If no host declares a pivot, from_manifest returns None and every host is addressed directly.

How they come together during evaluation

Once those are extracted, the manifest's role is essentially done — the rest is the discover→dispatch→collect logic operating on the address/port maps it produced:

- Discover: for each scenario.asset, resolve its host to (address, port) via _endpoint() (which consults the pivot router first, then the address map + port map) and run the nmap reachability scan.
- Dispatch: for each exploit step, resolve the target the same way and run ground_truth_exploit against that concrete (address, port).

So the clean separation is: the Scenario tells the agent what to prove (which assets, services, vulnerabilities, and chain), and the manifest tells it where to reach each of them — floating IP, remapped port, or a pivot forward through a foothold. The agent joins the two by host name: scenario.assets[*].host and scenario.vulnerabilities[*].asset_id → host are the keys it looks up in manifest["hosts"].

One consequence worth noting: because the agent keys entirely off manifest["hosts"] addresses, it's transport-agnostic — the identical evaluator code validates a local 127.0.0.1 docker stack and a live RFC1918 OpenStack stack, since the only difference between them is the addresses the deploy backend wrote into the manifest.



We were never shipping binaries. For Vulhub modules, the service is always planted with docker compose up — Vulhub is just a collection of docker-compose stacks. So docker compose up is the constant; what changed is what triggers it.

The two approaches:
- Old (SSH seeder): after the stack was up, the pipeline SSHed into each VM from the outside and ran the recipe there.
- New (cloud-init): each VM runs the same recipe itself, at boot, via user_data — no external control channel.

Both run the identical recipe (git sparse-checkout the Vulhub dir → docker compose up -d → wait for the port), authored once and shared.

Why we switched — the SSH approach had too many ways to fail:
- Needed the exact SSH key + user castle-vm primed onto the host.
- Needed correct floating-IP resolution — tricky on our all-RFC1918 cloud, where a naive heuristic picks the wrong address.
- Needed a reachable bastion / ProxyJump for internal hosts with no floating IP.
- Needed SSH up and accepting by the time it ran.
- Ran after deploy, so on AD scenarios (which stall at wait-for-hosts) it never even got its chance.

Every one of those is a precondition that can break independently, and any break means the service never gets planted → the Evaluation Agent finds a dead port.

Cloud-init removes that whole class: the service comes up during the VM's own boot, self-contained, before anything tries to reach it from outside — so there's no address to resolve, no key to match, no bastion to route through, no SSH to wait on. Boot lag is absorbed by the Evaluation Agent's readiness gate + retry. We kept the SSH seeder as an off-by-default --seed fallback for hand-repairing a host whose cloud-init failed.

Separate detail — image delivery: hosts with egress (our cloud) pull images live during docker compose up; egress-less hosts pre-bake them via docker save → docker image load. That's the only real "seeding binaries" concept, and it's independent of the SSH-vs-cloud-init switch.

One line: We switched from SSHing into VMs after deploy to having each VM run docker compose up itself at boot via cloud-init — because the SSH path depended on a fragile chain of preconditions (keys, floating-IP resolution, bastions, SSH timing) that cloud-init eliminates entirely.