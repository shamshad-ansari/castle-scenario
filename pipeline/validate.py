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

from typing import List

from pipeline.corpus.base import CorpusProvider
from pipeline.schema.models import Scenario
from pipeline.topology.catalog import (
    FLAVOR_CATALOG,
    IMAGE_CATALOG,
    ROLE_CATALOG,
    get_base_template,
)


def validate_scenario(
    scenario: Scenario,
    corpus: CorpusProvider,
    *,
    topology_provided: bool = False,
) -> List[str]:
    """Return a list of contract violations; empty list == valid.

    Args:
        scenario: The scenario to validate.
        corpus: Corpus used to confirm vulnerability provenance.
        topology_provided: When True, the topology came from an external source (e.g. a RAMPART
            ``openstack_config_generator`` YAML) rather than being parameterized from a built-in
            base template. In that mode the base-template *catalog* checks are skipped — the
            topology isn't one of the three known templates — but every other check (image/
            flavor/role membership, referential integrity, routes, assets, vulnerabilities, and
            attack paths) still runs against the provided topology.
    """
    problems: List[str] = []
    topo = scenario.topology

    # --- topology / base template ------------------------------------------- #
    # Skip the base-template catalog lookup for externally-provided topologies: they are
    # designed in RAMPART, not drawn from BASE_TEMPLATES, so neither the template name nor its
    # subnet set can be validated against the 3-entry catalog. All other topology checks below
    # (image/flavor/role membership, subnet/host referential integrity) still apply.
    base = None if topology_provided else get_base_template(topo.base_template)
    if not topology_provided and base is None:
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
        if not h.subnets:
            problems.append(f"host '{h.name}' is not attached to any subnet.")
        for sn in h.subnets:
            if sn not in subnet_names:
                problems.append(f"host '{h.name}' references undefined subnet '{sn}'.")
        for r in h.roles:
            if r.name not in ROLE_CATALOG:
                problems.append(f"host '{h.name}' uses unknown role '{r.name}'.")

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
    zero_days = 0
    known_cves = 0
    for v in scenario.vulnerabilities:
        if v.id in vuln_ids:
            problems.append(f"duplicate vulnerability id '{v.id}'.")
        vuln_ids.add(v.id)

        asset = asset_by_id.get(v.asset_id)
        if asset is None:
            problems.append(f"vulnerability '{v.id}' references undefined asset '{v.asset_id}'.")
        elif v.service not in {s.name for s in asset.services}:
            problems.append(
                f"vulnerability '{v.id}' targets service '{v.service}' not present on "
                f"asset '{v.asset_id}'."
            )

        if v.classification == "zero_day":
            zero_days += 1
            if v.cve is not None:
                problems.append(f"vulnerability '{v.id}' is a zero_day but has a CVE assigned.")
        else:
            known_cves += 1

        ref = v.corpus_ref
        if ref.source == "cybergym" and ref.record_id is not None:
            rec = corpus.get(ref.record_id)
            if rec is None:
                problems.append(
                    f"vulnerability '{v.id}' cites corpus record '{ref.record_id}' "
                    "that does not exist."
                )
            elif ref.project and rec.project != ref.project:
                problems.append(
                    f"vulnerability '{v.id}' project '{ref.project}' disagrees with corpus "
                    f"record project '{rec.project}'."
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
                    vuln = next(v for v in scenario.vulnerabilities if v.id == step.vulnerability_id)
                    if vuln.asset_id != step.to_asset:
                        problems.append(
                            f"attack path '{p.id}' step {step.order} exploits vuln "
                            f"'{vuln.id}' (on asset '{vuln.asset_id}') but targets asset "
                            f"'{step.to_asset}'."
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


def is_valid(
    scenario: Scenario,
    corpus: CorpusProvider,
    *,
    topology_provided: bool = False,
) -> bool:
    """Convenience wrapper: True iff the scenario has no contract violations."""
    return not validate_scenario(scenario, corpus, topology_provided=topology_provided)
