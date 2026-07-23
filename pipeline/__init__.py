"""CASTLE closed-loop scenario pipeline.

Human request -> Scenario Creation -> Deployment -> Evaluation -> (loop | Validated Scenario -> Corpus).

This package currently implements the *front half* of the loop: the machine-readable
Scenario contract ([schema][pipeline.schema]), the **input** Vulnerability-Module Library
([modules][pipeline.modules]), a catalog of deployable base topologies
([topology][pipeline.topology]), a contract validator that doubles as the feedback channel
([validate][pipeline.validate]), and the Scenario Creation Agent
([agents.scenario_creation][pipeline.agents.scenario_creation]).

Naming convention: `modules` is the *input* vulnerability library; `corpus` is the *output*
store of validated scenarios. The Deployment ([deploy][pipeline.deploy]) and Evaluation
([evaluate][pipeline.evaluate]) stages are placeholder packages for now; they consume the
same Scenario contract this package produces.
"""

__all__ = ["schema", "modules", "topology", "validate", "agents", "deploy", "evaluate", "corpus"]
