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
| `vulnerabilities` (each cites a corpus record) | Stage 1 | Stages 2–3 |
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
2. **Retrieve** a relevant candidate slice from the CyberGym corpus (deterministic ranking in
   Python) so the model selects *real* vulnerabilities and the candidate set fits in context.
3. **Generate** the full scenario as raw JSON via `messages.create()` and validate client-side with `Scenario.model_validate_json`. (The full Scenario schema is too large for the API's structured-output grammar compiler, so structured output is not used here.)
4. **Self-correct**: run [`validate_scenario`](validate.py); feed any problems back and regenerate
   (bounded retries). The **same feedback list** is how Stage 3 closes the outer loop — pass its
   findings via `ScenarioCreationAgent.create(request, feedback=[...])`.

[`validate_scenario`](validate.py) is a static contract checker (referential integrity, request
counts, catalog membership, whether the attack paths actually realize the requested behavior).
It does **not** prove emulation validity — that's Stage 3 over a live deployment.

### The vulnerability corpus (CyberGym)

[`pipeline/corpus/`](corpus/). Reference corpus: **CyberGym** (Wang et al., 2025,
[arXiv:2506.02548](https://arxiv.org/abs/2506.02548)) — 1,507 real-world vulnerabilities across
188 OSS projects, each with a vulnerable codebase, description, ground-truth PoC, and patch commit.

- [`CorpusProvider`](corpus/base.py) — adapter interface (swap in any corpus).
- [`CyberGymProvider`](corpus/cybergym.py) — reads CyberGym-shaped JSONL. Ships with a **12-record
  offline seed** ([`corpus/seed/cybergym_seed.jsonl`](corpus/seed/cybergym_seed.jsonl)) so the
  pipeline runs without the full dataset. Point `--corpus /path/to/cybergym.jsonl` at a full export
  for ground truth. Each record adds `service_hints`/`keywords` to map a library bug onto a
  *deployable* service (e.g. an OpenSSL bug → a TLS-terminating web server).

---

## Stage 0 — RAMPART topology front-end (optional)

By default Stage 1 *designs* the topology by parameterizing one of three base templates in
[`topology/catalog.py`](topology/catalog.py). Alternatively, a topology can be designed
externally in **RAMPART** (WebGME) and exported via its `openstack_config_generator` plugin;
Stage 1 then only overlays assets, vulnerabilities, and attack paths onto that fixed topology.

```
Stage 0 (RAMPART)  →  openstack_config_generator YAML  →  Stage 1 (--topology)  →  Scenario
   design in WebGME        (Heat generator map shape)        overlay vuln/paths
```

- [`topology/rampart.py`](topology/rampart.py) — `load_rampart_yaml(path) → Topology`. This is
  the **inverse of [`to_heat_dict`](topology/catalog.py)**: RAMPART emits the same Heat
  `generator` *map* shape the Deployment Agent consumes, so loading it back is a field rename
  plus array reconstruction (`hosts: {dc1: {...}}` → `hosts: [Host(name="dc1", ...)]`).
- `ScenarioCreationAgent.create(request, topology=...)` skips base-template selection. The
  supplied topology is **authoritative** — it is copied verbatim into the result, so the model
  cannot alter it; any asset that references a host outside it fails validation and triggers the
  repair loop.
- `validate_scenario(scenario, corpus, topology_provided=True)` skips only the base-template
  *catalog* checks (a RAMPART topology isn't one of the three known templates). Every other
  check — image/flavor/role membership, referential integrity, attack-path behavior — still runs
  against the provided topology.

Because the loader is the exact inverse of `to_heat_dict`, the offline test asserts a
host/subnet round-trip (`to_heat_dict → load_rampart_yaml` recovers the same topology).

> **Note on catalog membership:** images/flavors/roles in a RAMPART topology are still checked
> against the catalogs in [`topology/catalog.py`](topology/catalog.py). If RAMPART introduces
> names outside those catalogs, extend the catalogs (they are the deployability contract).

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

# Overlay onto an externally-designed RAMPART topology (Stage 0) instead of a base template:
python -m pipeline.run_scenario_creation \
  --request "Add 2 zero-days targeting OT assets, lateral movement across 3 subnets" \
  --topology my_rampart_topology.yaml \
  --out scenario.json
```

`--emit-heat` previews the Stage-2 handoff (the Heat `generator` dict). `--topology` takes a
RAMPART `openstack_config_generator` YAML and fixes the topology (see Stage 0 above). Exit code
`2` means the agent could not produce a contract-valid scenario within the repair budget
(problems printed to stderr) — that is exactly the signal the outer loop feeds back.

### Offline checks (no API key)

```bash
python -m pipeline.tests.test_contract            # corpus + validator (good & bad) + Heat conversion
python -m pipeline.tests.test_rampart             # RAMPART round-trip + topology-aware validation
python -m pipeline.tests.test_scenario_creation   # Stage 1 agent via a fake client (no API key)
python -m pipeline.tests.test_dockerfile_builder  # corpus → Dockerfile generator
python -m pipeline.tests.test_batch               # batch runner (N topologies → N scenarios)
python -m pipeline.tests.test_download_cybergym   # CyberGym dataset converter
python -m pipeline.export_schema                  # regenerate scenario.schema.json from the models
```

### Other tooling

- **Batch generation** — `python -m pipeline.run_batch --topology-dir ./topos --request "…"
  --out-dir ./scenarios` runs Stage 1 over many RAMPART topologies at once (the
  `VariableTopologyGenerator` → N scenarios path). Request is parsed once and reused.
- **Full corpus** — `python -m pipeline.corpus.download_cybergym --from-huggingface --out
  cybergym.jsonl` (or `--from-file <export>`) converts the 1,507-record CyberGym dataset into the
  JSONL `--corpus` reads. `service_hints` are inferred from the project name — review before deploy.
- **Corpus → Dockerfile** — `pipeline/deploy/dockerfile_builder.py` turns a `VulnRecord`
  (`pre_patch_commit` + `service_hints`) into a Dockerfile that builds the vulnerable commit as a
  network service (Modbus/TLS/generic TCP harness). A reviewed **scaffold**, not a guaranteed build
  — it's the concrete replacement for Stage 2's `pre_installed` fallback once that branch merges.

---

## Roadmap — Stages 2 & 3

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
- Tool-driven corpus retrieval (let the agent query the corpus mid-generation) instead of the
  current retrieve-then-generate slice.
- Generate-from-scratch topologies behind the same contract (today: parameterize the 3 base
  templates in [`topology/catalog.py`](topology/catalog.py), or supply an external RAMPART
  topology via `--topology` — see Stage 0).
- Batch generation: drive N RAMPART `VariableTopologyGenerator` outputs through `--topology` to
  produce a diverse scenario corpus at scale.
- Verify the `cage2` base template's subnet set against `docker-code/Config/heat/cage2.yaml`.
```
