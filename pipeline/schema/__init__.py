"""The machine-readable Scenario contract.

Every stage of the loop reads and writes this contract:

- Scenario Creation Agent **emits** a [`Scenario`][pipeline.schema.models.Scenario].
- Deployment Agent **reads** `scenario.topology` to generate Heat/Ansible artifacts.
- Evaluation Agent **reads** `scenario.attack_paths` and **writes** a
  [`ValidationResult`][pipeline.schema.models.ValidationResult].
- A passing scenario is bundled into a [`ValidatedScenario`][pipeline.schema.models.ValidatedScenario]
  for the corpus.
"""

from pipeline.schema.models import (
    Scenario,
    ScenarioRequest,
    Topology,
    Host,
    Subnet,
    Asset,
    Service,
    Vulnerability,
    CapabilityBase,
    CapabilityToken,
    CAPABILITY_TOKENS,
    AttackPath,
    AttackStep,
    ValidationResult,
    ValidatedScenario,
)

__all__ = [
    "Scenario",
    "ScenarioRequest",
    "Topology",
    "Host",
    "Subnet",
    "Asset",
    "Service",
    "Vulnerability",
    "CapabilityBase",
    "CapabilityToken",
    "CAPABILITY_TOKENS",
    "AttackPath",
    "AttackStep",
    "ValidationResult",
    "ValidatedScenario",
]
