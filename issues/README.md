# Issues — Native-Vulnerability Pivot (Option B: deploy via Ansible roles)

Tracer-bullet slices implementing the Docker→VM native-vulnerability pivot. Governing decision:
[`../docs/adr/0013-native-vulns-deploy-via-ansible-roles-not-cloud-init.md`](../docs/adr/0013-native-vulns-deploy-via-ansible-roles-not-cloud-init.md),
which reconciles the original cloud-init design (retired `shamshad-dev` ADRs 0001–0004 + its
`native-vulnerability-extensibility.md` design doc) with the mechanism that actually shipped on
this branch: the 16 self-verifying Ansible roles under [`../deploy_native/`](../deploy_native/).

**Under Option B, native vulnerabilities deploy by running the existing Ansible roles over SSH.**
The `native_service` / `native_config` schema and per-kind registry survive from the original
design; the executor they dispatch to runs `ansible-playbook deploy_native/site.yml` instead of
emitting a cloud-init boot script. These slices are re-scoped from the original S1–S6 accordingly.

> **Precondition the original slices did not have.** The deploy-pipeline spine (`DeployMethod`,
> `ModuleRecord`, the `DeploymentAgent`, the local/live backends, `run_deploy`/`run_local`) exists
> only on `personal/shamshad-dev` — **not on this branch**, whose `pipeline/` has a different
> scenario model and only `pipeline/deploy/dockerfile_builder.py`. So S1 is no longer a refactor of
> code that's here; it **ports the spine over and adapts it**. Every downstream slice depends on that.

Each slice cuts end-to-end (schema → deploy → evaluate → runnable gate) and is independently
verifiable.

## Slices

| # | Slice | Blocked by |
|---|---|---|
| [S1](S1-native-deploy-method-schema-and-emitter-registry.md) | Port the deploy spine + add native schema and an **Ansible-runner** deploy backend | — |
| [S2](S2-apache-native-service-local-loop.md) | Apache 2.4.49 role as `native_service`, proven on the local backend | S1 |
| [S3](S3-amd64-apache-provenance-arch-explicit.md) | Confirm the role builds on the range OS/arch (build-on-target; arch problem retired) | S1 |
| [S4](S4-apache-native-service-live-openstack.md) | Apache `native_service` proven live on OpenStack (Ansible-over-SSH delivery + teardown invariant) | S2, S3 |
| [S5](S5-sudo-nopasswd-native-config.md) | sudo-NOPASSWD `native_config` role: deploy + evaluator on-foothold exec + local-privesc profile | S2 |
| [S6](S6-full-native-chain-scenario.md) | Full native chain scenario (Apache RCE → sudo privesc) validated end-to-end | S4, S5 |

## Dependency order

```
S1 ──┬─> S2 ──┬─> S4 ──┐
     │        │        ├─> S6
     └─> S3 ──┘        │
              S2 ─> S5 ─┘
```

S2 and S3 run in parallel after S1. Under Option B the roles build from source **on the target**,
so S3 is much smaller than the original (the arm64/amd64 prebuilt-deb problem is gone) — it is now a
build-portability confirmation, not a package rebuild.
