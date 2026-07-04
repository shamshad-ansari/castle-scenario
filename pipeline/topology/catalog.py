"""Base-template catalog, role/image/flavor catalogs, and the array->Heat converter."""

from __future__ import annotations

from typing import Dict, List, Optional

from pydantic import BaseModel

from pipeline.schema.models import Topology


class BaseTemplate(BaseModel):
    """A proven Heat topology the agent may parameterize."""

    name: str
    description: str
    subnets: List[str]
    default_cloud_config: str = "vandy-kw"
    notes: str = ""


# Subnets confirmed from docker-code/Config/heat/cyberfortress-enterprise.yaml.
_CYBERFORTRESS_SUBNETS = ["enterprise", "engineering", "finance", "hr", "ot", "security", "gwwan"]

BASE_TEMPLATES: Dict[str, BaseTemplate] = {
    "cyberfortress-enterprise": BaseTemplate(
        name="cyberfortress-enterprise",
        description=(
            "Enterprise topology: Active Directory (dc1/dc2), CA hierarchy (rootca/subca), "
            "IIS web, per-segment OPNsense firewalls, Windows workstations (eng/fin/hr), an "
            "OT Ubuntu host, and blue-team monitoring (Velociraptor defender, Security Onion)."
        ),
        subnets=_CYBERFORTRESS_SUBNETS,
        notes="Best fit for AD + segmented enterprise + light OT requests.",
    ),
    "cyberfortress-enterprise-pulse": BaseTemplate(
        name="cyberfortress-enterprise-pulse",
        description=(
            "cyberfortress-enterprise plus a PULSE SCADA/OT workflow (PLC services, OT "
            "workflow roles) on the ot segment."
        ),
        subnets=_CYBERFORTRESS_SUBNETS,
        notes="Use when the request needs a live OT/SCADA process (power_grid/chemical_plant).",
    ),
    "cage2": BaseTemplate(
        name="cage2",
        description="CAGE-2 challenge network emulation (smaller, CybORG-aligned).",
        # Confirm the exact subnet set against docker-code/Config/heat/cage2.yaml before use.
        subnets=["user", "enterprise", "operational"],
        notes="Subnet set is approximate — verify against cage2.yaml before deploying.",
    ),
}

# Role names available under docker-code/RoleBasedProvisioning/ (non-role helper dirs excluded).
ROLE_CATALOG: List[str] = [
    "chemical_plant",
    "dashboard",
    "deploy_keys",
    "docker",
    "domain_accounts",
    "domain_controller",
    "domain_controller_leader",
    "elastic_agent",
    "enable_winrm",
    "filesystem",
    "game_coordinator",
    "install_ca_certs",
    "join_domain",
    "linux",
    "opnsense",
    "opnsense_modbus",
    "opnsense_pf",
    "ot_workflow_chemical_plant",
    "ot_workflow_power_grid",
    "plc",
    "pulse",
    "rampart_emu",
    "register_in_domain",
    "remove_control_dns",
    "reporter",
    "root_ca",
    "router",
    "security_onion",
    "shib_identity",
    "shib_moodle_identity",
    "shib_service",
    "ssh",
    "subordinate_ca",
    "velociraptor",
    "windows",
]

# Deployment-wide role dependencies. Each key role requires *some* host in the topology to
# carry every role in its value set. Derived from castle-vm's
# ``docker-code/RoleBasedProvisioning/<role>/role_spec.yaml`` ``depends_on_roles``, plus
# ``AnsibleFileGenerator``'s hard requirement that any domain-joining role resolve a
# ``domain_controller_leader``. OS-level / auto-implied roles (``windows``, ``linux``,
# ``register_in_domain``) are excluded — castle-vm injects those automatically. These are
# cross-host requirements: castle-vm only enforces them deep into the provisioning build, so
# catching them here turns a multi-minute deploy failure into an instant contract violation.
ROLE_REQUIRES_SOMEWHERE: Dict[str, List[str]] = {
    "domain_controller": ["domain_controller_leader"],
    "domain_accounts": ["domain_controller"],
    "filesystem": ["domain_controller_leader"],
    "join_domain": ["domain_controller_leader"],
    "root_ca": ["domain_controller_leader"],
    "subordinate_ca": ["root_ca"],
    "install_ca_certs": ["root_ca", "domain_controller_leader"],
    "remove_control_dns": ["domain_controller_leader"],
}

# Logical image names (resolved by the cloud-config image_map).
IMAGE_CATALOG: List[str] = [
    "bare_ubuntu22",
    "server_image",
    "client_24_04_image",
    "kali_image",
    "opnsense_image",
    "so_image",
    "win10pro",
    "win2k22",
]

# Logical flavor names (resolved by the cloud-config flavor_map).
FLAVOR_CATALOG: List[str] = [
    "small_flavor",
    "large_flavor",
    "kali_flavor",
    "sec_onion",
]

# Root-disk size (GiB) of each flavor, measured on kw-castle19 via the vandy-kw
# flavor_map. A host's flavor disk must be >= its image's virtual size or Nova
# aborts the build ("Flavor's disk is too small for requested image").
FLAVOR_DISK_GB: Dict[str, int] = {
    "small_flavor": 20,   # m1.small
    "large_flavor": 80,   # 8vcpu-16gbram-80gbdisk
    "kali_flavor": 80,    # 8vcpu-16gbram-80gbdisk
    "sec_onion": 200,     # sec_onion
}

# Virtual disk size (GiB) of each image, measured on kw-castle19 via the vandy-kw
# image_map. Note the compressed file size is much smaller and misleading.
IMAGE_VIRTUAL_GB: Dict[str, int] = {
    "bare_ubuntu22": 3,         # u22
    "client_24_04_image": 20,   # VelociraptorClient24_04Image
    "kali_image": 20,           # VelociraptorKali
    "opnsense_image": 20,       # VelociraptorOpnsenseImage
    "win2k22": 64,              # windows_server_2022-openstack
    "win10pro": 64,             # windows_10_pro-openstack
    "server_image": 80,         # VelociraptorServerImageUpdate12
    "so_image": 100,            # so-standaloneU (only fits sec_onion)
}

# OS family of each image, read from the vandy-kw cloud-config image_map (its entries are
# ``[glance_name, os_family]``). castle-vm auto-injects the OS-baseline role that matches this
# family, so a role whose provisioning must run on a given OS only works on an image of that
# family.
IMAGE_OS_FAMILY: Dict[str, str] = {
    "bare_ubuntu22": "linux",
    "server_image": "linux",
    "client_24_04_image": "linux",
    "kali_image": "linux",
    "opnsense_image": "freebsd",
    "so_image": "linux",
    "win10pro": "windows",
    "win2k22": "windows",
}

# Roles that must run on a host of a specific OS family. The Windows-native roles each carry
# ``windows`` in their castle-vm ``role_spec.yaml`` ``implied_roles`` (so windows is provisioned
# on that same host); the OPNsense roles run on the FreeBSD-based opnsense image. Pairing one of
# these with an image of the wrong family fails deep inside provisioning — the same class of
# late failure as a flavor/image disk mismatch — so the validator catches it up front. The
# OS-baseline roles castle-vm injects automatically from the image family (``linux``,
# ``register_in_domain``, ``join_domain``) are intentionally omitted.
ROLE_REQUIRES_OS_FAMILY: Dict[str, str] = {
    "windows": "windows",
    "domain_controller": "windows",
    "domain_controller_leader": "windows",
    "root_ca": "windows",
    "subordinate_ca": "windows",
    "remove_control_dns": "windows",
    "opnsense": "freebsd",
    "opnsense_pf": "freebsd",
    "opnsense_modbus": "freebsd",
}


def get_base_template(name: str) -> Optional[BaseTemplate]:
    return BASE_TEMPLATES.get(name)


def to_heat_dict(topology: Topology) -> dict:
    """Convert the contract's array-shaped topology into the Heat ``generator`` map shape.

    This is the handoff point to the Deployment Agent: the dict returned here matches the
    structure of ``docker-code/Config/heat/*.yaml`` and can be serialized to YAML and fed to
    the existing ``OpenstackStackCreator`` path.
    """
    hosts: Dict[str, dict] = {}
    for h in topology.hosts:
        entry: Dict[str, object] = {"image": h.image, "flavor": h.flavor}
        if len(h.subnets) == 1:
            entry["subnet"] = h.subnets[0]
        elif h.subnets:
            entry["subnet_list"] = list(h.subnets)
        if h.floating_ip:
            entry["floating_ip"] = True
        if h.is_router:
            entry["is_router"] = True
        if h.master:
            entry["master"] = True
        if h.roles:
            entry["roles"] = {r.name: list(r.args) for r in h.roles}
        hosts[h.name] = entry

    subnets: Dict[str, dict] = {}
    for s in topology.subnets:
        sub: Dict[str, object] = {}
        if s.routes:
            sub["router_table"] = {r.dest_subnet: r.via_host for r in s.routes}
        subnets[s.name] = sub

    return {"hosts": hosts, "subnets": subnets, "type": "generator"}
