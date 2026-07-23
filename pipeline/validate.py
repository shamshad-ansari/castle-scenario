"""Static contract validator for a [`Scenario`][pipeline.schema.models.Scenario].

This checks *internal consistency and request-conformance* — referential integrity, count
constraints, catalog membership, and whether the attack paths actually realize the requested
behavior. It does **not** prove the scenario works in emulation (that is the Evaluation
Agent's job over a live deployment).

The function returns a flat list of human-readable problems. An empty list means the
scenario satisfies its contract. The same list is the **feedback channel**: the Scenario
Creation Agent's self-correction loop feeds these strings back in to regenerate, and the
Evaluation Agent appends its own emulation findings to the same channel.
"""

from __future__ import annotations

from typing import List, Set

from pipeline.modules.base import ModuleProvider
from pipeline.schema.models import CAPABILITY_TOKENS, Scenario
from pipeline.topology.catalog import (
    FLAVOR_CATALOG,
    FLAVOR_DISK_GB,
    IMAGE_CATALOG,
    IMAGE_OS_FAMILY,
    IMAGE_VIRTUAL_GB,
    ROLE_CATALOG,
    ROLE_REQUIRES_OS_FAMILY,
    ROLE_REQUIRES_SOMEWHERE,
    get_base_template,
)


def _base_capability(token: str) -> str:
    """Return the bare capability of a token, dropping any ':<asset>' binding."""
    return token.split(":", 1)[0]


def _state_satisfies(required: str, state: Set[str]) -> bool:
    """Whether a required capability token is already in the attacker's state.

    A required token is met by any state token with the same base capability whose binding is
    at least as specific: a bound requirement (``user_shell_on:web``) needs that exact binding
    or the bare capability in state, while a bare requirement is met by the bare token or any
    binding of it.
    """
    if required in state:
        return True
    req_base = _base_capability(required)
    req_bound = ":" in required
    for have in state:
        if _base_capability(have) != req_base:
            continue
        if not req_bound:
            # Bare requirement: any binding (or the bare token) of the same capability works.
            return True
        if ":" not in have:
            # Holding the bare capability covers any specific binding of it.
            return True
    return False


def _objective_tokens(*texts: str) -> Set[str]:
    """Extract capability tokens named in free-text objective / success-criteria strings."""
    found: Set[str] = set()
    for text in texts:
        lowered = text.lower()
        for token in CAPABILITY_TOKENS:
            if token in lowered:
                found.add(token)
    return found


# Public names for the capability-state model, so the Evaluation Agent (Stage 3) can prove
# chaining over *live* evidence with the exact semantics the static validator uses here.
state_satisfies = _state_satisfies
objective_tokens = _objective_tokens
base_capability = _base_capability


def validate_scenario(
    scenario: Scenario, library: ModuleProvider, *, require_runnable: bool = False
) -> List[str]:
    """Return a list of contract violations; empty list == valid.

    With ``require_runnable`` the check additionally rejects any placed vulnerability whose module
    is not proven runnable in the current environment
    ([`ModuleRecord.runnable`][pipeline.modules.base.ModuleRecord]), so contract-valid implies
    deployable+evaluatable. Left off (the default) the check stays purely about internal
    consistency and request-conformance — a scenario can then be contract-valid yet reference a
    module we cannot deploy/exploit here (e.g. an AD design blocked on Windows priming).
    """
    problems: List[str] = []
    topo = scenario.topology

    # --- topology / base template ------------------------------------------- #
    base = get_base_template(topo.base_template)
    if base is None:
        problems.append(
            f"topology.base_template '{topo.base_template}' is not a known base template."
        )

    host_names = {h.name for h in topo.hosts}
    subnet_names = {s.name for s in topo.subnets}

    if base is not None:
        for s in subnet_names:
            if s not in base.subnets:
                problems.append(
                    f"subnet '{s}' is not provided by base template '{base.name}' "
                    f"(available: {', '.join(base.subnets)})."
                )

    for h in topo.hosts:
        if h.image not in IMAGE_CATALOG:
            problems.append(f"host '{h.name}' uses unknown image '{h.image}'.")
        if h.flavor not in FLAVOR_CATALOG:
            problems.append(f"host '{h.name}' uses unknown flavor '{h.flavor}'.")
        image_gb = IMAGE_VIRTUAL_GB.get(h.image)
        flavor_gb = FLAVOR_DISK_GB.get(h.flavor)
        if image_gb is not None and flavor_gb is not None and flavor_gb < image_gb:
            problems.append(
                f"host '{h.name}' flavor '{h.flavor}' has a {flavor_gb} GB disk, too small "
                f"for image '{h.image}' ({image_gb} GB) — Nova will refuse to build it."
            )
        if not h.subnets:
            problems.append(f"host '{h.name}' is not attached to any subnet.")
        for sn in h.subnets:
            if sn not in subnet_names:
                problems.append(f"host '{h.name}' references undefined subnet '{sn}'.")
        img_family = IMAGE_OS_FAMILY.get(h.image)
        for r in h.roles:
            if r.name not in ROLE_CATALOG:
                problems.append(f"host '{h.name}' uses unknown role '{r.name}'.")
            required_os = ROLE_REQUIRES_OS_FAMILY.get(r.name)
            if required_os and img_family is not None and img_family != required_os:
                problems.append(
                    f"host '{h.name}' role '{r.name}' needs a {required_os} image but "
                    f"'{h.image}' is a {img_family} image — castle-vm cannot provision it."
                )

    for s in topo.subnets:
        for route in s.routes:
            if route.dest_subnet not in subnet_names:
                problems.append(
                    f"subnet '{s.name}' route targets undefined subnet '{route.dest_subnet}'."
                )
            if route.via_host not in host_names:
                problems.append(
                    f"subnet '{s.name}' route via undefined host '{route.via_host}'."
                )

    # --- deploy readiness: roles & master ----------------------------------- #
    # castle-vm only surfaces these deep into the provisioning build (an OpenStack stack is
    # already up by then), so encode its preconditions here to fail in milliseconds instead.
    roles_present = {r.name for h in topo.hosts for r in h.roles}
    for h in topo.hosts:
        for r in h.roles:
            for required in ROLE_REQUIRES_SOMEWHERE.get(r.name, ()):
                if required not in roles_present:
                    problems.append(
                        f"host '{h.name}' role '{r.name}' requires some host to carry role "
                        f"'{required}', but no host does."
                    )

    # The master is the bastion/coordinator castle-vm SSH-proxies provisioning through. It is
    # only needed once provisioning runs (i.e. some host carries a role); when needed, exactly
    # one host must be master and it must own a floating IP, since castle-vm resolves the
    # master's public address from its floating IP and aborts the build otherwise.
    masters = [h for h in topo.hosts if h.master]
    if roles_present and len(masters) != 1:
        problems.append(
            f"topology must have exactly one master host, but has {len(masters)} "
            f"({', '.join(m.name for m in masters) or 'none'})."
        )
    for m in masters:
        if not m.floating_ip:
            problems.append(
                f"master host '{m.name}' has no floating IP; castle-vm cannot resolve its "
                "public address to reach the deployment."
            )

    # --- assets ------------------------------------------------------------- #
    asset_ids = set()
    asset_by_id = {}
    for a in scenario.assets:
        if a.id in asset_ids:
            problems.append(f"duplicate asset id '{a.id}'.")
        asset_ids.add(a.id)
        asset_by_id[a.id] = a
        if a.host not in host_names:
            problems.append(f"asset '{a.id}' references undefined host '{a.host}'.")
        else:
            host = next(h for h in topo.hosts if h.name == a.host)
            if a.subnet not in host.subnets:
                problems.append(
                    f"asset '{a.id}' subnet '{a.subnet}' is not one of host '{a.host}' "
                    f"subnets ({', '.join(host.subnets)})."
                )
        svc_names = [s.name for s in a.services]
        if len(svc_names) != len(set(svc_names)):
            problems.append(f"asset '{a.id}' has duplicate service names.")

    # requested asset-type coverage
    present_types = {a.type for a in scenario.assets}
    for want in scenario.request.asset_types:
        if want not in present_types:
            problems.append(f"requested asset_type '{want}' is not present in any asset.")

    # --- vulnerabilities ---------------------------------------------------- #
    vuln_ids = set()
    vuln_by_id = {}
    zero_days = 0
    known_cves = 0
    for v in scenario.vulnerabilities:
        if v.id in vuln_ids:
            problems.append(f"duplicate vulnerability id '{v.id}'.")
        vuln_ids.add(v.id)
        vuln_by_id[v.id] = v

        asset = asset_by_id.get(v.asset_id)
        target_service = None
        if asset is None:
            problems.append(f"vulnerability '{v.id}' references undefined asset '{v.asset_id}'.")
        else:
            target_service = next((s for s in asset.services if s.name == v.service), None)
            if target_service is None:
                problems.append(
                    f"vulnerability '{v.id}' targets service '{v.service}' not present on "
                    f"asset '{v.asset_id}'."
                )

        if v.classification == "zero_day":
            zero_days += 1
            # A zero-day is presented undisclosed and must hide its CVE from the player.
            if v.disclosed:
                problems.append(f"vulnerability '{v.id}' is a zero-day but marked disclosed.")
        else:
            known_cves += 1

        # The placed vuln must reference a real library module (the foreign key that supplies its
        # deploy method and ground-truth exploit). The module also pins the service/port the
        # exploit drives, so the placed service must line up with it.
        module = library.get(v.module_id)
        if module is None:
            problems.append(
                f"vulnerability '{v.id}' references module '{v.module_id}' "
                "that is not in the library."
            )
        else:
            if require_runnable and not module.runnable:
                problems.append(
                    f"vulnerability '{v.id}' references module '{v.module_id}', which is not "
                    "runnable in this environment (not deployable+exploitable end-to-end); the "
                    "deployed scenario could not be evaluated. Choose a runnable module."
                )
            if v.service != module.service:
                problems.append(
                    f"vulnerability '{v.id}' targets service '{v.service}' but module "
                    f"'{v.module_id}' exploits service '{module.service}'."
                )
            if target_service is not None and target_service.port != module.port:
                problems.append(
                    f"vulnerability '{v.id}' service '{v.service}' listens on port "
                    f"{target_service.port} but module '{v.module_id}' expects port {module.port}."
                )

        # The chaining vocabulary is closed: every grants/requires base must be a known token.
        for token in list(v.requires) + list(v.grants):
            if _base_capability(token) not in CAPABILITY_TOKENS:
                problems.append(
                    f"vulnerability '{v.id}' uses capability token '{token}' "
                    "outside the closed vocabulary."
                )

    # --- count constraints vs request --------------------------------------- #
    want = scenario.request.vulnerabilities
    if len(scenario.vulnerabilities) != want.total:
        problems.append(
            f"request asks for {want.total} vulnerabilities but scenario has "
            f"{len(scenario.vulnerabilities)}."
        )
    if want.zero_days and zero_days != want.zero_days:
        problems.append(
            f"request asks for {want.zero_days} zero-days but scenario has {zero_days}."
        )
    if want.known_cves and known_cves != want.known_cves:
        problems.append(
            f"request asks for {want.known_cves} known-CVE vulns but scenario has {known_cves}."
        )

    # --- attack paths ------------------------------------------------------- #
    if not scenario.attack_paths:
        problems.append("scenario has no attack paths.")

    max_subnets_traversed = 0
    any_lateral = False
    for p in scenario.attack_paths:
        # The attacker starts outside the network: only external reachability is assumed.
        state: Set[str] = {"network_reachable"}
        chain_broken = False
        for idx, step in enumerate(sorted(p.steps, key=lambda s: s.order), 1):
            if step.order != idx:
                problems.append(
                    f"attack path '{p.id}' steps are not 1..N contiguous (got order {step.order} "
                    f"at position {idx})."
                )
            if step.from_asset is not None and step.from_asset not in asset_ids:
                problems.append(
                    f"attack path '{p.id}' step {step.order} from undefined asset '{step.from_asset}'."
                )
            if step.to_asset not in asset_ids:
                problems.append(
                    f"attack path '{p.id}' step {step.order} to undefined asset '{step.to_asset}'."
                )
            if step.to_subnet not in subnet_names:
                problems.append(
                    f"attack path '{p.id}' step {step.order} to undefined subnet '{step.to_subnet}'."
                )
            if step.vulnerability_id is not None:
                if step.vulnerability_id not in vuln_ids:
                    problems.append(
                        f"attack path '{p.id}' step {step.order} exploits undefined "
                        f"vulnerability '{step.vulnerability_id}'."
                    )
                else:
                    vuln = vuln_by_id[step.vulnerability_id]
                    if vuln.asset_id != step.to_asset:
                        problems.append(
                            f"attack path '{p.id}' step {step.order} exploits vuln "
                            f"'{vuln.id}' (on asset '{vuln.asset_id}') but targets asset "
                            f"'{step.to_asset}'."
                        )
                    # Chaining proof: this step is reachable only if every capability it
                    # requires is already in the attacker's state. Report the first break and
                    # stop walking — later preconditions can't be trusted past a broken link.
                    if not chain_broken:
                        unmet = [
                            t for t in vuln.requires if not _state_satisfies(t, state)
                        ]
                        if unmet:
                            problems.append(
                                f"attack path '{p.id}' step {step.order} exploits vuln "
                                f"'{vuln.id}' but its precondition is unsatisfied: missing "
                                f"{', '.join(sorted(unmet))} (attacker state: "
                                f"{', '.join(sorted(state)) or 'empty'})."
                            )
                            chain_broken = True
                        else:
                            # Exploiting the vuln adds its granted capabilities to the state.
                            state.update(vuln.grants)

        # The objective is proven only if the final attacker state holds every objective token
        # named by the path, and only when the chain stayed intact end to end.
        wanted = _objective_tokens(p.objective, *p.success_criteria)
        if not chain_broken and wanted:
            unreached = [t for t in sorted(wanted) if not _state_satisfies(t, state)]
            if unreached:
                problems.append(
                    f"attack path '{p.id}' never reaches its objective: final attacker state "
                    f"lacks {', '.join(unreached)}."
                )

        traversed = {step.to_subnet for step in p.steps}
        traversed.update(step.from_subnet for step in p.steps if step.from_subnet)
        max_subnets_traversed = max(max_subnets_traversed, len(traversed))
        if len({step.to_asset for step in p.steps}) > 1:
            any_lateral = True
        if not p.success_criteria:
            problems.append(f"attack path '{p.id}' has no success criteria.")

    behavior = scenario.request.attack_behavior
    if behavior.lateral_movement_required and not any_lateral:
        problems.append(
            "request requires lateral movement but no attack path moves across multiple assets."
        )
    if max_subnets_traversed < behavior.min_subnets_traversed:
        problems.append(
            f"request requires traversing >= {behavior.min_subnets_traversed} subnets but the "
            f"deepest attack path crosses {max_subnets_traversed}."
        )

    return problems


def is_valid(scenario: Scenario, library: ModuleProvider) -> bool:
    """Convenience wrapper: True iff the scenario has no contract violations."""
    return not validate_scenario(scenario, library)
