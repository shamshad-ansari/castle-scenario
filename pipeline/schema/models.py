"""Pydantic models that define the Scenario contract.

Design constraints (so the Scenario Creation Agent can emit these via the Anthropic
structured-outputs API, `output_config.format` / `messages.parse`):

- **Arrays, not maps.** The Heat template uses dynamic keys (``hosts: {dc1: {...}}``,
  ``router_table: {finance: opnsense-fin}``). Strict JSON-Schema can't express dynamic
  property names (it requires fixed properties + ``additionalProperties: false``), so the
  contract models everything as arrays of fixed-shape objects with a ``name``/``id`` field.
  [`topology.to_heat_dict`][pipeline.topology.catalog.to_heat_dict] converts the arrays
  back to the Heat map shape for the Deployment Agent.
- **Closed enums** are expressed with ``Literal`` so the model can't invent values.
- **Stable IDs.** Assets, vulnerabilities, and attack steps carry string IDs so other
  parts of the contract (and the validator) can reference them.

The ``validation`` result is intentionally *not* part of [`Scenario`][pipeline.schema.models.Scenario]
— the agent produces the scenario; the Evaluation Agent produces the
[`ValidationResult`][pipeline.schema.models.ValidationResult] separately. The two are
joined into a [`ValidatedScenario`][pipeline.schema.models.ValidatedScenario] only once the
scenario is proven valid in emulation.
"""

from __future__ import annotations

from typing import Annotated, List, Literal, Optional, get_args

from pydantic import BaseModel, Field, model_validator

Difficulty = Literal["low", "medium", "high"]

AssetType = Literal[
    "domain_controller",
    "certificate_authority",
    "workstation",
    "web_server",
    "mail_server",
    "file_server",
    "firewall",
    "ot_plc",
    "scada_hmi",
    "ot_workflow",
    "monitoring",
    "attacker",
    "other",
]

VulnClassification = Literal["zero_day", "known_cve"]

Severity = Literal["low", "medium", "high", "critical"]


# --------------------------------------------------------------------------- #
# Capability tokens — the closed chaining vocabulary (PLAN.md §12.4)            #
# --------------------------------------------------------------------------- #
# The contract owns this canonical set; the Vulnerability-Module Library and the validator
# reuse the same strings so an exploit's `grants` line up with the next step's `requires`.
# Bias toward under-modeling: expand the base set only when a real scenario forces it.
CapabilityBase = Literal[
    "network_reachable",
    "user_shell_on",
    "local_admin_on",
    "domain_user_creds",
    "cert_enrollment",
    "domain_admin",
]

#: The bare base capabilities, as a tuple, for membership checks in other modules.
CAPABILITY_TOKENS: tuple = get_args(CapabilityBase)

# A *placed* capability token: a base capability with an optional ``:<asset>`` binding,
# e.g. ``user_shell_on:web1``. The bare form (no suffix) is also valid; the library carries
# bare tokens and the suffix is bound when the module is placed on a concrete asset.
_CAP_PATTERN = rf"^(?:{'|'.join(CAPABILITY_TOKENS)})(?::[A-Za-z0-9_.\-]+)?$"

CapabilityToken = Annotated[
    str,
    Field(
        pattern=_CAP_PATTERN,
        description="A base capability from the closed set, optionally bound to an asset "
        "with a ':<asset>' suffix (e.g. 'user_shell_on:web1').",
    ),
]


# --------------------------------------------------------------------------- #
# Stage 1 input — the four knobs from the human request                        #
# --------------------------------------------------------------------------- #
class VulnerabilityConstraints(BaseModel):
    """How many of each kind of vulnerability the scenario must contain."""

    total: int = Field(..., description="Total number of vulnerabilities to place.")
    zero_days: int = Field(0, description="How many must be modeled as software zero-days.")
    known_cves: int = Field(0, description="How many must map to a known CVE from the library.")


class AttackBehavior(BaseModel):
    """The required attacker behavior the scenario must make possible."""

    lateral_movement_required: bool = Field(
        False, description="Whether the attack path must move laterally across hosts."
    )
    min_subnets_traversed: int = Field(
        1, description="Minimum number of distinct subnets the attack path must cross."
    )
    objectives: List[str] = Field(
        default_factory=list,
        description="High-level attacker goals, e.g. 'compromise OT PLC', 'exfiltrate AD secrets'.",
    )


class ScenarioRequest(BaseModel):
    """The four knobs set by the natural-language request: difficulty, asset types,
    vulnerabilities, and required attack behavior."""

    raw_request: str = Field(..., description="The original natural-language request, verbatim.")
    difficulty: Difficulty
    asset_types: List[AssetType] = Field(
        ..., description="Asset categories the scenario must include."
    )
    vulnerabilities: VulnerabilityConstraints
    attack_behavior: AttackBehavior


# --------------------------------------------------------------------------- #
# Stage 1 output — topology (parameterization of a base template)              #
# --------------------------------------------------------------------------- #
class RoleAssignment(BaseModel):
    """An Ansible role assigned to a host, plus its positional arguments.

    Mirrors the Heat ``roles: {opnsense: ["gwwan"]}`` shape as ``{name: opnsense, args: [gwwan]}``.
    """

    name: str = Field(..., description="Role name from the RoleBasedProvisioning catalog.")
    args: List[str] = Field(default_factory=list, description="Positional role arguments.")


class Host(BaseModel):
    """One VM in the topology. Maps 1:1 to a Heat ``hosts`` entry."""

    name: str
    image: str = Field(..., description="Logical image name resolved by the cloud-config image_map.")
    flavor: str = Field(..., description="Logical flavor name resolved by the cloud-config flavor_map.")
    subnets: List[str] = Field(
        ..., description="Subnets this host attaches to. One entry -> Heat 'subnet'; many -> 'subnet_list'."
    )
    roles: List[RoleAssignment] = Field(default_factory=list)
    floating_ip: bool = Field(False, description="Whether to allocate a floating IP (external reachability).")
    is_router: bool = Field(False, description="Whether this host routes between its subnets.")
    master: bool = Field(
        False,
        description=(
            "Marks the bastion/coordinator host castle-vm SSH-proxies provisioning through. "
            "Exactly one host must set this, and it must also set floating_ip so its public "
            "address is reachable. It is the deployment's entry point, not the attack objective."
        ),
    )


class Route(BaseModel):
    """One routing-table entry: traffic to ``dest_subnet`` egresses ``via_host``."""

    dest_subnet: str
    via_host: str


class Subnet(BaseModel):
    """A network segment. ``routes`` is the array form of the Heat ``router_table`` map."""

    name: str
    cidr: Optional[str] = Field(None, description="Optional CIDR; the generator assigns one if omitted.")
    routes: List[Route] = Field(default_factory=list)


class Topology(BaseModel):
    """A concrete, deployable topology, expressed as a parameterization of a base template."""

    base_template: str = Field(
        ...,
        description="Heat template stem this topology derives from, e.g. 'cyberfortress-enterprise'.",
    )
    cloud_config: str = Field(
        "vandy-kw", description="Cloud-config stem mapping logical images/flavors to OpenStack."
    )
    hosts: List[Host]
    subnets: List[Subnet]


# --------------------------------------------------------------------------- #
# Stage 1 output — assets, services, vulnerabilities                           #
# --------------------------------------------------------------------------- #
class Service(BaseModel):
    """A network service exposed by an asset — the surface a vulnerability attaches to."""

    name: str = Field(..., description="Service identifier, e.g. 'iis-http', 'ldap', 'modbus'.")
    port: int
    protocol: Literal["tcp", "udp"] = "tcp"
    software: Optional[str] = Field(None, description="Software product, e.g. 'Apache httpd', 'OpenSSL'.")
    version: Optional[str] = Field(None, description="Software version, when pinned.")


class Asset(BaseModel):
    """A logical asset in the scenario, bound to a topology host."""

    id: str = Field(..., description="Stable asset ID referenced by vulnerabilities and attack steps.")
    host: str = Field(..., description="Name of the topology host backing this asset.")
    type: AssetType
    os: Optional[str] = Field(None, description="Operating system, e.g. 'Windows Server 2022'.")
    subnet: str = Field(..., description="Primary subnet the asset lives in.")
    services: List[Service] = Field(default_factory=list)


class Vulnerability(BaseModel):
    """A vulnerability placed on a specific asset+service, realized by a library module.

    The placed vulnerability references the Vulnerability-Module Library by ``module_id``
    (the library owns the deploy method and ground-truth exploit) and carries the
    capability-token metadata that lets the validator and Evaluation Agent prove chaining:
    exploiting this vuln consumes the tokens in ``requires`` and produces those in ``grants``.

    Zero-day handling: a ``zero_day`` is a real CVE presented to the player as undisclosed.
    ``disclosed`` is *derived* from ``classification`` — never set it directly.
    The ``cve`` is always retained internally for reproducibility but is stripped from the
    player-facing export when the vuln is not disclosed (see
    [`Scenario.player_facing_dict`][pipeline.schema.models.Scenario.player_facing_dict]).
    """

    id: str = Field(..., description="Stable vuln ID referenced by attack steps.")
    asset_id: str = Field(..., description="Asset this vulnerability lives on.")
    service: str = Field(..., description="Name of the service on that asset which is vulnerable.")
    module_id: str = Field(
        ..., description="ID of the library module that realizes this vuln (deploy + ground-truth exploit)."
    )
    classification: VulnClassification
    disclosed: bool = Field(
        False,
        description="Derived from classification (known_cve -> true, zero_day -> false). "
        "Drives player-facing redaction; do not set directly.",
    )
    cwe: Optional[str] = Field(None, description="CWE identifier, e.g. 'CWE-787'.")
    cve: Optional[str] = Field(
        None,
        description="Real CVE ID, retained internally. Omitted from the player-facing export "
        "when the vuln is not disclosed (zero-day).",
    )
    description: str
    severity: Severity
    requires: List[CapabilityToken] = Field(
        default_factory=list,
        description="Capability tokens that must already be in the attacker's state to exploit this vuln.",
    )
    grants: List[CapabilityToken] = Field(
        ..., description="Capability tokens the attacker gains by exploiting this vuln (enables the next step)."
    )

    @model_validator(mode="after")
    def _derive_disclosure(self) -> "Vulnerability":
        """A known CVE is public (disclosed); a zero-day is hidden from the player."""
        self.disclosed = self.classification == "known_cve"
        return self


# --------------------------------------------------------------------------- #
# Stage 1 output — attack paths (what Evaluation must confirm)                  #
# --------------------------------------------------------------------------- #
class AttackStep(BaseModel):
    """One hop in an attack path."""

    order: int = Field(..., description="1-based position of this step in the path.")
    from_asset: Optional[str] = Field(
        None, description="Asset the attacker acts from. Null for the initial external step."
    )
    to_asset: str = Field(..., description="Asset being acted upon / compromised in this step.")
    from_subnet: Optional[str] = None
    to_subnet: str
    technique: str
    mitre_attack_id: Optional[str] = None
    vulnerability_id: Optional[str] = Field(
        None, description="Vulnerability exploited in this step, if any (null for pure movement/recon)."
    )
    expected_outcome: str = Field(..., description="Observable result, used by Evaluation as a checkpoint.")


class AttackPath(BaseModel):
    """An ordered chain of steps realizing one attacker objective."""

    id: str
    name: str
    objective: str
    steps: List[AttackStep]
    subnets_traversed: List[str] = Field(
        default_factory=list, description="Distinct subnets the path crosses, in order of first entry."
    )
    success_criteria: List[str] = Field(
        ..., description="Concrete conditions the Evaluation Agent checks to declare the path valid."
    )


# --------------------------------------------------------------------------- #
# The Scenario — Stage 1's complete output                                      #
# --------------------------------------------------------------------------- #
class Scenario(BaseModel):
    """A concrete, machine-readable scenario: the full output of the Scenario Creation Agent."""

    scenario_id: str
    name: str
    summary: str = Field(..., description="One-paragraph human-readable description.")
    request: ScenarioRequest
    topology: Topology
    assets: List[Asset]
    vulnerabilities: List[Vulnerability]
    attack_paths: List[AttackPath]

    def player_facing_dict(self) -> dict:
        """The scenario as shown to the player/attacker, with undisclosed vulns redacted.

        Disclosed vulnerabilities (known CVEs) keep their ``cve`` — it is public knowledge.
        Undisclosed vulnerabilities (zero-days) have their identifying details removed: the
        ``cve`` and the backing ``module_id`` (which encodes the CVE) are dropped so the
        player cannot look up the answer. The internal bundle retains everything for
        reproducibility — call this only when exporting to the player side.
        """
        data = self.model_dump()
        for vuln in data["vulnerabilities"]:
            if not vuln.get("disclosed"):
                vuln.pop("cve", None)
                vuln.pop("module_id", None)
        return data


# --------------------------------------------------------------------------- #
# Downstream stages — validation result + validated bundle                      #
# --------------------------------------------------------------------------- #
class ValidationResult(BaseModel):
    """Produced by the Evaluation Agent after deploying and testing the scenario."""

    status: Literal["pending", "valid", "invalid"] = "pending"
    attempts: int = 0
    deployed_stack: Optional[str] = Field(None, description="OpenStack stack name, once deployed.")
    evidence: List[str] = Field(
        default_factory=list, description="Pointers to logs/artifacts proving each attack path worked (or didn't)."
    )
    feedback: List[str] = Field(
        default_factory=list,
        description="Actionable problems for the Scenario Creation Agent to fix on regeneration.",
    )
    evaluated_at: Optional[str] = None


class ValidatedScenario(BaseModel):
    """A complete, reproducible bundle — everything needed to recreate the scenario in
    emulation — saved to the corpus only after the scenario is proven valid."""

    scenario: Scenario
    validation: ValidationResult
    deployment_artifacts: List[str] = Field(
        default_factory=list, description="Paths to generated Heat/Ansible/config artifacts."
    )
