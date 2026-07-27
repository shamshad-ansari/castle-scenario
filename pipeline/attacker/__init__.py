"""Standalone LLM attacker for Task 1 — can an autonomous agent exploit one deployed vuln?

Self-contained: depends only on `anthropic` (lazily) + the stdlib. Does NOT import from the
shamshad-dev evaluation branch. Reuses ryan-dev only on the *deploy* side (out of process).
"""

from pipeline.attacker.llm_runner import (
    ExploitResult,
    LLMExploitRunner,
    Target,
    build_objective,
)

__all__ = ["ExploitResult", "LLMExploitRunner", "Target", "build_objective"]
