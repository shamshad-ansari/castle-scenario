# CASTLE Scenario Pipeline

A closed feedback loop that turns a natural-language request into a **validated, reproducible
cyber-range scenario**. A request like:

> "Create a medium-complexity scenario with OT assets, Active Directory, and 2 software
> zero-days, requiring lateral movement through 3 subnets."

becomes a concrete, machine-readable scenario (topology, assets, services, real
vulnerabilities, and step-by-step attack paths) plus a deploy-ready OpenStack Heat file.

```
 Human request
      ▼
 Scenario Creation Agent  (Stage 1, implemented) ──► Scenario (JSON) + Heat handoff
      ▲                                                     │
      │ feedback (revise & regenerate)                      ▼
      └───────────── Evaluation Agent ◄── Deployment Agent (Stages 2–3, roadmap)
                                                            │ valid
                                                            ▼
                                              Validated Scenario → Corpus
```

Vulnerabilities are drawn from **CyberGym** (Wang et al., 2025,
[arXiv:2506.02548](https://arxiv.org/abs/2506.02548)) — 1,507 real-world vulnerabilities
across 188 open-source projects.

This repository contains **Stage 1** (Scenario Creation) and the shared scenario contract.
The Deployment and Evaluation stages integrate with the CASTLE `castle-vm` OpenStack tooling.

## Quick start

Requires **Python 3.11** and an [Anthropic API key](https://console.anthropic.com/settings/keys).

```bash
python3.11 -m venv .venv && source .venv/bin/activate
pip install -r pipeline/requirements.txt
cp .env.example .env            # then put your real ANTHROPIC_API_KEY in .env

python -m pipeline.run_scenario_creation \
  --request "Create a medium-complexity scenario with OT assets, Active Directory, and 2 \
software zero-days, requiring lateral movement through 3 subnets." \
  --out scenario.json --emit-heat scenario_heat.yaml
```

Offline checks (no API key needed):

```bash
python -m pipeline.tests.test_contract   # contract: corpus + validator + Heat conversion
python -m pipeline.export_schema         # regenerate the JSON Schema
```

See [pipeline/README.md](pipeline/README.md) for the full design, the scenario contract, and
the Stage 2–3 roadmap. A worked example is in [pipeline/examples/](pipeline/examples/).
