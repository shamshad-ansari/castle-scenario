"""CASTLE closed-loop scenario pipeline.

Human request -> Scenario Creation -> Deployment -> Evaluation -> (loop | Validated Scenario -> Corpus).

This package currently implements the *front half* of the loop: the machine-readable
Scenario contract ([schema][pipeline.schema]), a vulnerability corpus adapter built around
the real CyberGym dataset ([corpus][pipeline.corpus]), a catalog of deployable base
topologies ([topology][pipeline.topology]), a contract validator that doubles as the
feedback channel ([validate][pipeline.validate]), and the Scenario Creation Agent
([agents.scenario_creation][pipeline.agents.scenario_creation]).

The Deployment and Evaluation agents are stubbed in the README roadmap; they consume the
same Scenario contract this package produces.
"""

__all__ = ["schema", "corpus", "topology", "validate", "agents"]
