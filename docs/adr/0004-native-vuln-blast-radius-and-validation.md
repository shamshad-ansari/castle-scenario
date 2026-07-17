# 0004. Native-process vulnerabilities: teardown-between-runs invariant and per-profile runnable gate

Date: 2026-07-16
Status: Accepted

## Context

A natively-running vulnerable process has no container boundary: a real exploit gives real access to
the real VM, not a sandbox (ADR-0001, ADR-0002). This ADR records what that changes for
network/lifecycle discipline and for the `runnable` gate, and — as the design brief asked — flags
explicitly where the answer is "no change" and where it is not.

Relevant existing facts: the manifest is address-level and transport-agnostic (the Evaluation Agent
reads only host/port/pivot, not deploy mechanism); cloud-init `user_data` fires **only** on a fresh
instance CREATE, never on redeploy onto an existing stack (findings §4.1); the runnable gate today
asserts `runnable ⇒ kind == "vulhub"` with a single exploit profile (`{host}/{port}` only, a
self-contained remote tool, a `success_signal`).

Full analysis: `docs/design/native-vulnerability-extensibility.md` §8–§10.

## Decision

**Blast radius / isolation — no new mechanism, one hardened invariant.**
- Security-group and subnet scoping are unchanged: these VMs stay on isolated per-scenario range
  subnets, and the SG opens only the intended service port + pivot SSH. The container boundary was
  never the range-perimeter control (the SG was); native RCE is simply a *more faithful* host
  foothold than a shell-in-a-container.
- **Teardown-between-runs becomes a required invariant, not just good practice.** A
  natively-compromised VM has no container to remove back to clean, and cloud-init only re-plants on
  a fresh CREATE. So a scenario carrying any native module must never be redeployed onto an existing
  stack; the live path `--clean-stacks` and CREATEs fresh. The live deployer should enforce this,
  not merely document it.

**Manifest / Evaluation Agent — no change for `native_service`.** A native service presents host:port
exactly like a Vulhub service, so the manifest and evaluator cannot tell them apart. Flagged
explicitly per the brief: genuinely no change, *because* the manifest describes reachability, not
mechanism.

**`native_config` changes an evaluation assumption.** A local privesc has no listening port; its
`ground_truth_exploit` (`sudo -n id` → `uid=0`) must run **in the foothold's shell**, executed *on*
the foothold, not from the evaluator against a `{host}:{port}`. The evaluator gains a modest new
capability: run an exploit as a remote command over the SSH channel the pivot router already opens
(creds already available). This is new plumbing, not "no change."

**The runnable gate splits into two profiles and adds a deploy preflight.**
- Relax `kind == "vulhub"` to a positive "deployable end-to-end here" check
  (`kind ∈ {vulhub, native_service, native_config}`).
- **Network-service profile** (`vulhub`, `native_service`): exploit uses only `{host}/{port}`, a
  self-contained remote tool, a real `success_signal`. **Plus, for `native_service`, a deploy
  preflight the Docker gate never needed:** the recipe's `artifacts` must resolve for the target arch
  and the boot script must be well-formed.
- **Local-privesc profile** (`native_config`): exploit runs on the foothold, tool may be `sudo`/local,
  success is an observed local state change (`uid=0`). Depends on the on-foothold exec capability
  above; no `native_config` module is `runnable` until that exists.

## Consequences

- Native scenarios cost a full teardown + fresh CREATE per run (no stack reuse) — slower iteration,
  bought in exchange for a clean, reproducible starting state each run.
- `runnable` is no longer one-size: it gains a deployment dimension (artifact/arch resolvability) and
  a second exploit-execution model (on-foothold, no port). This is the meaningful difference from how
  Docker modules prove runnable, where deployment was assumed uniform.
- The Apache `native_service` module is `runnable: false` until the arch preflight passes (matching
  amd64 debs exist); the sudo `native_config` module is `runnable: false` until the evaluator's
  on-foothold exec lands. Both are library-valid meanwhile.
- A residual correctness obligation the gate does *not* yet cover: for a privesc chain to be real,
  the `native_config` sudoers target user must equal the user the upstream RCE executes as. This is a
  placement-time binding (a future validator check), tracked in the design doc's deferrals log.
