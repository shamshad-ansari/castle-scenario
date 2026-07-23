# CASTLE Closed-Loop Scenario Pipeline

A closed feedback loop that turns a natural-language request into a **validated, reproducible
cyber-range scenario**. A scenario only enters the final corpus after it has been deployed and
proven valid in emulation.

```
 Human request
      │  "medium scenario, OT assets + AD, 2 software zero-days, lateral movement through 3 subnets"
      ▼
┌─────────────────────┐   Scenario (machine-readable contract)
│ Scenario Creation   │──────────────────────────────────────────┐
│ Agent  (Stage 1) ✅ │   topology · assets · vulns · attack paths │
└─────────────────────┘                                           ▼
      ▲                                              ┌─────────────────────┐
      │                                              │ Deployment Agent     │  Heat + Ansible
      │ feedback (same channel as the validator)     │ (Stage 2) ⏳         │  → OpenStack
      │                                              └─────────────────────┘
      │                                                          │ deployed stack
      │                                              ┌─────────────────────┐
      └──────────────────────────────────────────────│ Evaluation Agent     │  reproduce attack
              invalid → revise & regenerate           │ (Stage 3) ⏳         │  paths on the live net
                                                      └─────────────────────┘
                                                                 │ valid
                                                                 ▼
                                                      ValidatedScenario → Corpus
```

**Status:** Stage 1 (Scenario Creation) is implemented and runnable. Stages 2–3 are scaffolded
as a roadmap below; they consume the same [`Scenario`](schema/models.py) contract Stage 1 emits.

The deployment + evaluation *machinery* already exists in this repo — this pipeline wraps it:
- Stage 2 reuses `docker-code/Python/OpenstackStackCreator.py` (via the array→Heat converter
  [`topology.to_heat_dict`](topology/catalog.py)) and the `RoleBasedProvisioning/` roles.
- Stage 3 reuses `run-experiment.py`'s discover→dispatch→collect flow to reproduce attack paths.

---

## The Scenario contract (the linchpin)

Every stage reads/writes one machine-readable object — [`pipeline/schema/models.py`](schema/models.py)
(Pydantic), exported as JSON Schema in [`scenario.schema.json`](schema/scenario.schema.json)
(`python -m pipeline.export_schema`). Key parts:

| Field | Produced by | Consumed by |
|---|---|---|
| `request` (difficulty, asset_types, vulnerabilities, attack_behavior) | NL parse | everything |
| `topology` (base_template + hosts/subnets, as arrays) | Stage 1 | Stage 2 → Heat |
| `assets` + `services` | Stage 1 | Stages 2–3 |
| `vulnerabilities` (each cites a module-library record) | Stage 1 | Stages 2–3 |
| `attack_paths` (ordered, observable steps) | Stage 1 | **Stage 3** (must reproduce) |
| `ValidationResult` | **Stage 3** | feedback loop / corpus |

The contract uses **arrays, not maps** (e.g. `hosts: [...]` with a `name` field) so the agent can
emit it via the Anthropic structured-outputs API, which can't express dynamic JSON keys.
[`topology.to_heat_dict`](topology/catalog.py) converts back to the Heat `hosts: {dc1: {...}}`
map shape for deployment.

---

## Stage 1 — Scenario Creation Agent

[`pipeline/agents/scenario_creation.py`](agents/scenario_creation.py). Model: `claude-opus-4-8`.

1. **Parse** the NL request into the four knobs ([`ScenarioRequest`](schema/models.py)) — structured output.
2. **Retrieve** a relevant candidate slice from the Vulnerability-Module Library (deterministic
   ranking in Python) so the model selects *real* modules by `module_id` and the candidate set fits in context.
3. **Generate** the full scenario as raw JSON via `messages.create()` and validate client-side with `Scenario.model_validate_json`. Each placed vuln references a candidate `module_id` and carries the module's `grants`/`requires` capability tokens (with the `:<asset>` binding) so the steps chain. (The full Scenario schema is too large for the API's structured-output grammar compiler, so structured output is not used here.)
4. **Self-correct**: run [`validate_scenario`](validate.py); feed any problems back and regenerate
   (bounded retries). The validator's chaining proof is part of that feedback, so a broken
   attack chain is repaired in-loop. The **same feedback list** is how Stage 3 closes the outer
   loop — pass its findings via `ScenarioCreationAgent.create(request, feedback=[...])`.

A worked output is committed under [`examples/`](examples/): the POC chain
`Apache foothold → credential harvest → AD CS ESC1 → DCSync`, reaching `domain_admin` across
three subnets, alongside its `to_heat_dict` handoff.

[`validate_scenario`](validate.py) is a static contract checker (referential integrity, request
counts, catalog membership, whether the attack paths actually realize the requested behavior).
It does **not** prove emulation validity — that's Stage 3 over a live deployment.

### The Vulnerability-Module Library (input source)

[`pipeline/modules/`](modules/) is the pipeline's **input** vulnerability source: the agent
draws *real* vulnerabilities from here rather than inventing them. A module is one atomic,
deployable, exploitable vulnerability per service or container (a Vulhub compose, a native
castle role, or — rarely — a pinned vulnerable image), referenced by `module_id`. Each ships
with a documented `ground_truth_exploit`, a `success_signal`, and `grants`/`requires`
capability tokens that let the validator and Evaluation Agent prove one step enables the next.
Scenario complexity comes from composing many atomic modules across hosts, not from any one
module being complex.

- [`ModuleProvider`](modules/base.py) — generic adapter interface (swap in any source);
  [`ModuleRecord`](modules/base.py) is the record shape.
- [`ModuleLibraryProvider`](modules/library.py) — default provider, reads one `ModuleRecord`
  per JSONL line and ships a **7-module offline seed**
  ([`modules/seed/modules.jsonl`](modules/seed/modules.jsonl)) covering the POC slice (Apache
  2.4.49, ADCS ESC1, a DC objective) plus a few more Vulhub services. Point
  `--library /path/to/modules.jsonl` at a larger file to grow the library.

> **Naming:** `pipeline/modules/` is the *input* Vulnerability-Module Library;
> `pipeline/corpus/` is the *output* store of **validated** scenarios. "Corpus" refers only to
> the validated output.

---

## Usage

```bash
pip install -r pipeline/requirements.txt
export ANTHROPIC_API_KEY=sk-ant-...        # a standalone API key

# Generate a scenario from a natural-language request:
python -m pipeline.run_scenario_creation \
  --request "Create a medium-complexity scenario with OT assets, Active Directory, and 2 \
software zero-days, requiring lateral movement through 3 subnets." \
  --out scenario.json --emit-heat scenario_heat.yaml
```

`--emit-heat` previews the Stage-2 handoff (the Heat `generator` dict). Exit code `2` means the
agent could not produce a contract-valid scenario within the repair budget (problems printed to
stderr) — that is exactly the signal the outer loop feeds back.

### Offline checks (no API key)

```bash
python -m pipeline.tests.test_modules    # module library: load, lookup, ranking, deploy policy
python -m pipeline.tests.test_creation   # creation agent (stubbed client) + the worked example
python -m pipeline.export_schema         # regenerate scenario.schema.json from the models
```

### Run the whole loop locally with Docker (no OpenStack, no API key)

The fastest way to *run and check the pipeline live* is the local docker-compose backend. It
writes the deployment artifacts, brings every Vulhub module in the scenario up on **this machine**
with `docker compose up` — each on a collision-free dynamic host port published on `127.0.0.1` —
and (with `--evaluate`) runs the Evaluation Agent straight against those containers. Only the
Vulhub (Linux/container) modules run here; `castle_role` modules (Active Directory, ADCS, …) need
the real OpenStack range.

```bash
# Bring the all-Linux example slice up and validate it end to end:
python -m pipeline.run_local --scenario pipeline/examples/scenario_linux_pivot.json --evaluate

# Tear the local containers back down when done:
python -m pipeline.run_local --scenario pipeline/examples/scenario_linux_pivot.json --down
```

Needs `docker` (with the compose plugin) and `git`; `--evaluate` also needs `nmap` and whatever
binary each module's `ground_truth_exploit` invokes (e.g. castle-vm's `RBGScripts` — point at them
with `--exploit-cwd`). The same on-host `docker compose up` also runs over SSH on real VMs after a
live OpenStack deploy — see `run_deploy.py --live` and `deploy/seeding.py`.

---

## Roadmap — Stages 2 & 3

The stage packages are scaffolded: [`pipeline/deploy/`](deploy/) (Stage 2) and
[`pipeline/evaluate/`](evaluate/) (Stage 3) exist as placeholders; their implementations are
pending.

**Deployment Agent (Stage 2).** Input: `Scenario`. Output: deployment artifacts + a live stack.
- `to_heat_dict(scenario.topology)` → YAML → `OpenstackStackCreator(args).create_stacks()`
  (same path as [`deploy_cyberfortress_native.py`](../deploy_cyberfortress_native.py)).
- Map `assets`/`services`/`vulnerabilities` onto `RoleBasedProvisioning` roles + per-host config
  (where a vulnerable service version must be installed/exposed).
- Write a deployment manifest (stack name, host→floating-IP map) for Stage 3.

**Evaluation Agent (Stage 3).** Input: `Scenario` + deployment manifest. Output: `ValidationResult`.
- Reuse `run-experiment.py`'s discover→dispatch→collect structure to drive each `attack_path`'s
  steps against the live network and check every step's `expected_outcome` / `success_criteria`.
- **valid** → assemble a [`ValidatedScenario`](schema/models.py) bundle and save to the corpus.
- **invalid** → emit `ValidationResult.feedback` and call
  `ScenarioCreationAgent.create(request, feedback=...)` to revise and regenerate.

### Possible enhancements
- Tool-driven library retrieval (let the agent query the module library mid-generation) instead
  of the current retrieve-then-generate slice.
- Generate-from-scratch topologies behind the same contract (today: parameterize the 3 base
  templates in [`topology/catalog.py`](topology/catalog.py)).
- Verify the `cage2` base template's subnet set against `docker-code/Config/heat/cage2.yaml`.
```
