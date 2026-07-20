# castle-vm + Docker-based Vulnerabilities: What We Found

_Notes from the castle-scenarios pipeline, written to compare against your own castle-vm work.
Everything below is grounded in this repo (`pipeline/`) and a local, still-uncommitted patch to
castle-vm — file paths and function names are included so you can grep your own checkout for the
equivalent pieces._

---

## 1. What we were trying to build (the philosophy)

The goal was an architecture where **any vulnerability, given a Docker image for it, can be
deployed onto an OpenStack VM through castle-vm** and then exploited over the VM's real network
address — not just run locally in a container.

We picked [Vulhub](https://github.com/vulhub/vulhub) as the vulnerability source: it's a large,
already-maintained library of one-directory-per-CVE `docker-compose.yml` stacks, each with a
documented exploitation procedure. The appeal is that it decouples "which vulnerability" from
"how do I provision it" — instead of hand-building a bespoke castle-vm role per CVE, every Vulhub
vulnerability is stood up with the exact same generic recipe:

```
git sparse-checkout <vulhub-dir>  →  docker compose up -d  →  wait for the port
```

Parameterized only by `(vulhub_dir, port)`. One mechanism, N vulnerabilities, near-zero bespoke
engineering per CVE. That's the trade we were optimizing for: breadth/velocity of coverage over
hand-crafted realism.

---

## 2. The core discovery: stock castle-vm cannot do this

**castle-vm, unmodified, has no way to run arbitrary provisioning at VM boot.** We went looking
for the hook and it doesn't exist:

- `docker-code/Python/OpenstackStackCreator.py::get_host_resource_dict` builds the
  `OS::Nova::Server` properties dict from each host's `host_data`, but never forwards anything
  resembling a boot script (Nova `user_data`) to the server resource. There is no per-host
  cloud-init concept in the Heat generation path at all.
- castle-vm's own `docker` role (`RoleBasedProvisioning/docker`) looks like it should cover this,
  but its `copy_docker_compose_file` task expects a `compose.yml` that is only ever produced by
  castle-vm's separate docker-compose **cluster** backend — not the OpenStack path. Point that role
  at an OpenStack-deployed host and it fails with `FileNotFoundError:
  RoleBasedProvisioning/docker/Files/compose.yml`. It was never built to plant an arbitrary Vulhub
  compose on a Nova VM.

So: **"deploy any Docker image to an OpenStack VM via castle-vm" is not a feature of castle-vm as
shipped.** If someone on your team ran a container successfully on an OpenStack VM, it almost
certainly happened *outside* castle-vm's own provisioning (a manually-created VM, a manual SSH
session, cloud-config baked directly into the image, etc.) rather than through castle-vm actually
wiring the container into its deploy flow. That distinction matters — it's easy to conclude "it
works" from a manual test that never actually exercised castle-vm's Heat/provisioning code at all.

---

## 3. The fix we made (small, still uncommitted, worth checking if you have it)

We patched `OpenstackStackCreator.py` to add a **per-host `user_data` passthrough**: if a host's
`host_data` carries a `user_data` key, set `properties["user_data"]` and
`properties["user_data_format"] = "RAW"` on the Nova server resource. That's it — one additive
branch. castle-vm has no host-key schema/allowlist (it reads keys à la carte), so hosts that don't
carry the key are completely unaffected — existing Heat output is byte-identical.

**This patch currently only exists in our local checkout — it is not committed, not upstream.**
`git status` on our castle-vm sibling repo shows `OpenstackStackCreator.py` as modified/uncommitted
right now. If your castle-vm doesn't have an equivalent change, this is very likely why a
container's port is reachable *on the VM* but not from outside: nothing ever told Nova to run a
boot/provisioning script, so however the container got there, it's not part of what castle-vm's
own deploy pipeline manages or exposes.

With the patch, our Deployment Agent (`pipeline/deploy/cloudinit.py`) emits a cloud-init boot
script per Vulhub-carrying host — the exact sparse-clone → `docker compose up -d` → wait-for-port
recipe — and castle-vm's Heat layer now carries it through to the VM's own boot. This is **live
verified**: a Vulhub Apache (`CVE-2021-41773`) planted this way was reached and exploited over its
real OpenStack floating IP, and a second Vulhub service (Jenkins, `CVE-2018-1000861`) was reached
through a pivot from that first host. Both are proven end-to-end, not just deployed-and-assumed.

---

## 4. Bottlenecks we hit getting there

These are worth checking against your own setup — several look like "it doesn't work" but are
actually a specific, narrow root cause:

1. **Cloud-init only fires on a *fresh* instance CREATE, not on every `--deploy`.** If a stack
   already exists and you redeploy onto it, the new `user_data` never runs — you'll read a stale
   (or empty) `cloud-init-output.log` and could easily conclude the mechanism doesn't work at all
   when really the VM was never recreated. Always tear down (`--clean-stacks`) before testing a
   `user_data` change.

2. **Floating IP resolution is wrong by default on an all-RFC1918 cloud.** If your OpenStack tenant
   lives entirely in `10.0.0.0/8` (floating network included), a resolver that assumes "floating IP
   = the non-private-looking address" silently discards the real floating IP. We had to
   cross-reference `openstack floating ip list` directly (same approach castle-vm's own
   `AnsibleFileGenerator.get_master_ip_address` uses — it keys on neutron's
   `OS-EXT-IPS:type == floating`). Symptom if you hit this: the VM is Active and reachable by hand,
   but your deploy manifest/tooling has `floating_ip = null` or picks the wrong address.

3. **Internal hosts have no floating IP by design — that's not a bug.** A host modeled as
   internal-only in the topology is deliberately unreachable from outside; you have to route
   through a foothold host (we use `ssh -N -L` through the host that owns the pivot). If your
   evaluation can't reach a host directly, check whether that host is supposed to have a floating
   IP at all before assuming something is broken.

4. **Windows/AD hosts stall the whole deploy.** `wait-for-hosts` in castle-vm's flow has a
   30-minute SSH timeout, and Windows SSH-key priming as shipped is hardcoded for a different
   topology than ours — so any scenario mixing AD hosts with our Vulhub hosts currently can't
   complete a live deploy. We scope AD roles out of what we deploy live for now.

5. **Domain-joining a Linux host breaks its container networking.** castle-vm's domain-join
   rewrites a host's DNS resolvers to point only at the AD DCs (which don't forward upstream), and
   Docker inherits that resolver config — so any container that needs to `apt`/pull at deploy time
   silently fails to resolve DNS. Our rule: a host is domain-joined **or** runs containers, never
   both.

6. **Two Vulhub composes can collide on the same host port.** Several Vulhub stacks default to the
   same published port (e.g. `8080`). Running two side by side on one machine needs a dynamic port
   override + a recorded port map, otherwise the second `docker compose up` silently fails or
   overwrites the first's binding.

---

## 5. What we hit on the evaluation side

Getting a vulnerability *deployed* is only half the loop — proving it's *exploitable* surfaced its
own issues:

1. **Don't trust a pre-written exploit script without checking it matches your actual success
   condition.** We had a module whose declared `ground_truth_exploit` pointed at a script written
   for a *different variant* of the same CVE than the one the module's `success_signal` expected
   (a reverse-shell RCE script vs. a file-disclosure signal) — so it consistently "failed" for a
   reason that had nothing to do with the deployment being broken. Replacing it with a
   self-contained exploit (a plain `curl` request matching the declared success string) fixed it.
   The lesson: verify the exploit you run actually produces the artifact your pass/fail check is
   looking for.

2. **Prefer self-contained exploits over ones that depend on external tooling/state** (a running
   `msfconsole`, a listener host, a wordlist, a specific attacker-side binary). Anything requiring
   infrastructure beyond `{host}`/`{port}` is a second thing that can silently fail and get
   misread as "the vulnerability isn't really exploitable."

3. **A "can't reach it" failure and a "wrong credentials" failure look identical from the outside
   unless you check carefully.** We initially assumed a pivot route was broken when the real cause
   was placeholder SSH credentials that never authenticated to the foothold host.

4. **Readiness matters as much as reachability.** A freshly-booted container can take real time to
   come up (first-boot image build, compose pulling images). Probing it once and calling it dead is
   a false negative — we gate exploit attempts on a reachability check with bounded retry, so a
   startup race isn't mistaken for "this vulnerability doesn't work."

---

## 6. tl;dr for your AI agent to check against your code

- Does your castle-vm fork/checkout have a `user_data` (or equivalent cloud-init) passthrough from
  the Heat host stanza to the Nova server resource? If not, no boot-time provisioning is possible —
  check `OpenstackStackCreator.py` / your Heat template generator for this.
- If a container is reachable on the VM locally but not via the floating IP: check (a) whether that
  host is even supposed to have a floating IP, (b) whether your floating-IP resolver correctly
  identifies it on an RFC1918-only cloud, and (c) whether the relevant security group actually opens
  that port externally.
- If a deploy "doesn't seem to do anything new": confirm the VM was actually recreated — cloud-init
  only runs once, at first boot.
- If an exploit against a deployed vulnerability fails: confirm the exploit you're running matches
  the exact CVE variant/success condition you're checking for, not just the CVE number.
