"""Parse a RAMPART ``openstack_config_generator`` YAML into the Scenario contract's
[`Topology`][pipeline.schema.models.Topology].

This is the **reverse of [`to_heat_dict`][pipeline.topology.catalog.to_heat_dict]**: RAMPART's
plugin emits the same Heat ``generator`` *map* shape the Deployment Agent consumes, so loading
it back is mostly a field rename and array reconstruction.

    RAMPART output (map shape):           Topology contract (array shape):
      type: generator                       Topology(
      hosts:                                  base_template="rampart",
        dc1:                                   hosts=[Host(name="dc1", image="win2k22",
          image: win2k22                                 flavor="large_flavor",
          flavor: large_flavor                           subnets=["enterprise"],
          subnet: enterprise                             roles=[RoleAssignment("domain_controller")])],
          roles: {domain_controller: []}      subnets=[Subnet(name="enterprise",
        opnsense-ot:                                     routes=[Route("ot", "opnsense-ot")])],
          subnet_list: [enterprise, ot]     )
          is_router: true
      subnets:
        enterprise:
          router_table: {ot: opnsense-ot}

This unlocks RAMPART as a Stage 0 topology front-end: the Scenario Creation Agent overlays
assets/vulnerabilities/attack-paths onto a fixed, externally-designed topology instead of
parameterizing one of the three built-in base templates.
"""

from __future__ import annotations

from pathlib import Path
from typing import List, Union

from pipeline.schema.models import Host, RoleAssignment, Route, Subnet, Topology

# Sentinel base_template for externally-supplied topologies. The validator's base-template
# catalog check is skipped in topology-provided mode (see validate_scenario), so this value is
# informational only — it is never looked up against BASE_TEMPLATES.
RAMPART_BASE_TEMPLATE = "rampart"


def _parse_roles(raw) -> List[RoleAssignment]:
    """Convert the Heat ``roles: {name: [args]}`` map into a RoleAssignment list."""
    if not raw:
        return []
    if not isinstance(raw, dict):
        raise ValueError(f"'roles' must be a map of role_name -> args, got {type(raw).__name__}.")
    roles: List[RoleAssignment] = []
    for name, args in raw.items():
        if args is None:
            args = []
        if not isinstance(args, list):
            raise ValueError(f"role '{name}' args must be a list, got {type(args).__name__}.")
        roles.append(RoleAssignment(name=str(name), args=[str(a) for a in args]))
    return roles


def _parse_host(name: str, spec: dict) -> Host:
    if not isinstance(spec, dict):
        raise ValueError(f"host '{name}' must be a mapping, got {type(spec).__name__}.")

    # A host carries either a single 'subnet' or a 'subnet_list' (multi-homed router).
    if "subnet_list" in spec:
        subnets = list(spec["subnet_list"])
    elif "subnet" in spec:
        subnets = [spec["subnet"]]
    else:
        subnets = []

    image = spec.get("image")
    flavor = spec.get("flavor")
    if image is None or flavor is None:
        raise ValueError(f"host '{name}' is missing required 'image' and/or 'flavor'.")

    return Host(
        name=name,
        image=str(image),
        flavor=str(flavor),
        subnets=[str(s) for s in subnets],
        roles=_parse_roles(spec.get("roles")),
        floating_ip=bool(spec.get("floating_ip", False)),
        is_router=bool(spec.get("is_router", False)),
        master=bool(spec.get("master", False)),
    )


def _parse_subnet(name: str, spec) -> Subnet:
    # RAMPART emits ``subnetname: {}`` for a plain segment, or with a router_table.
    spec = spec or {}
    if not isinstance(spec, dict):
        raise ValueError(f"subnet '{name}' must be a mapping, got {type(spec).__name__}.")
    routes = [
        Route(dest_subnet=str(dest), via_host=str(via))
        for dest, via in (spec.get("router_table") or {}).items()
    ]
    return Subnet(name=name, cidr=spec.get("cidr"), routes=routes)


def parse_rampart_dict(
    data: dict,
    *,
    base_template: str = RAMPART_BASE_TEMPLATE,
    cloud_config: str = "vandy-kw",
) -> Topology:
    """Parse an already-loaded RAMPART generator dict into a [`Topology`][pipeline.schema.models.Topology].

    Args:
        data: The parsed YAML, in the Heat ``generator`` map shape.
        base_template: Sentinel recorded in ``Topology.base_template``. Overridden by a
            top-level ``base_template`` key in ``data`` if present.
        cloud_config: Cloud-config stem. Overridden by a top-level ``cloud_config`` key.
    """
    if not isinstance(data, dict):
        raise ValueError(
            f"RAMPART topology must be a mapping at the top level, got {type(data).__name__}."
        )

    hosts_raw = data.get("hosts") or {}
    subnets_raw = data.get("subnets") or {}
    if not isinstance(hosts_raw, dict) or not isinstance(subnets_raw, dict):
        raise ValueError("RAMPART topology 'hosts' and 'subnets' must both be mappings.")

    hosts = [_parse_host(name, spec) for name, spec in hosts_raw.items()]
    subnets = [_parse_subnet(name, spec) for name, spec in subnets_raw.items()]

    return Topology(
        base_template=str(data.get("base_template", base_template)),
        cloud_config=str(data.get("cloud_config", cloud_config)),
        hosts=hosts,
        subnets=subnets,
    )


def load_rampart_yaml(
    path: Union[str, Path],
    *,
    base_template: str = RAMPART_BASE_TEMPLATE,
    cloud_config: str = "vandy-kw",
) -> Topology:
    """Load a RAMPART ``openstack_config_generator`` YAML file into a [`Topology`][pipeline.schema.models.Topology].

    Raises:
        FileNotFoundError: if ``path`` does not exist.
        ValueError: if the file is not valid RAMPART generator YAML.
    """
    import yaml  # local import; PyYAML is an optional runtime dep

    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"RAMPART topology file not found: {p}")
    data = yaml.safe_load(p.read_text(encoding="utf-8"))
    return parse_rampart_dict(data, base_template=base_template, cloud_config=cloud_config)
