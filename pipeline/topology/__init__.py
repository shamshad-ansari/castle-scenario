"""Deployable base topologies and the array->Heat converter.

The Scenario Creation Agent parameterizes one of a small set of *proven* base topologies
(rather than generating Heat from scratch). This package describes what each base template
offers — its subnets, the role catalog, and the image/flavor names — and converts the
contract's array-shaped [`Topology`][pipeline.schema.models.Topology] back into the Heat
``hosts``/``subnets`` map shape the existing deploy driver consumes.
"""

from pipeline.topology.catalog import (
    BASE_TEMPLATES,
    ROLE_CATALOG,
    IMAGE_CATALOG,
    FLAVOR_CATALOG,
    BaseTemplate,
    get_base_template,
    to_heat_dict,
)

__all__ = [
    "BASE_TEMPLATES",
    "ROLE_CATALOG",
    "IMAGE_CATALOG",
    "FLAVOR_CATALOG",
    "BaseTemplate",
    "get_base_template",
    "to_heat_dict",
]
