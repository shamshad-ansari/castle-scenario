"""Validated-Scenario Corpus writer — persists the pipeline's primary research artifact.

Only scenarios the Evaluation Agent has proven work in emulation are written here, and only
after the determinism gate is met: **two consecutive PASS runs** (the same policy that admits
exploits to the library, applied to whole scenarios). A single PASS, or any FAIL, writes
nothing — its feedback routes back to the Scenario Creation Agent instead.

Each entry is a complete, reloadable bundle on disk:

```
<corpus root>/<scenario_id>/
  bundle.json              the ValidatedScenario (scenario + canonical validation + asset index)
  scenario.player.json     the player-facing scenario, with zero-day details redacted
  validation/
    report.json            the canonical (final, passing) ValidationResult
    runs.json              every run in the passing streak, for provenance
    evidence.txt           per-step exploit evidence, human-readable
  deployment/              the Deployment Agent's assets (Heat, gradle.properties, manifest,
                           Vulhub composes) — everything needed to redeploy
  README.md                human-readable provenance + redeploy instructions
```

[`ValidatedScenarioCorpus.load`][pipeline.corpus.writer.ValidatedScenarioCorpus.load] reads
``bundle.json`` back into a [`ValidatedScenario`][pipeline.schema.models.ValidatedScenario], so
the corpus round-trips.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from pipeline.deploy import DeploymentPlan
from pipeline.schema.models import Scenario, ValidatedScenario, ValidationResult

__all__ = [
    "DEFAULT_CORPUS_DIR",
    "REQUIRED_CONSECUTIVE_PASSES",
    "two_consecutive_pass",
    "CorpusEntry",
    "ValidatedScenarioCorpus",
]

#: The default on-disk location of the corpus, alongside this package.
DEFAULT_CORPUS_DIR = Path(__file__).resolve().parent / "store"

#: PLAN.md §12.3: a scenario is admitted only after this many consecutive PASS runs.
REQUIRED_CONSECUTIVE_PASSES = 2


def two_consecutive_pass(
    runs: Sequence[ValidationResult], *, required: int = REQUIRED_CONSECUTIVE_PASSES
) -> bool:
    """True when the most recent ``required`` runs are all ``valid``.

    "Consecutive" is read off the tail of the run history: ``[invalid, valid, valid]`` passes
    the gate (the streak ends valid), while ``[valid, invalid, valid]`` does not (the streak
    was broken). Fewer than ``required`` runs never passes.
    """
    if required <= 0 or len(runs) < required:
        return False
    return all(r.status == "valid" for r in runs[-required:])


@dataclass
class CorpusEntry:
    """A written corpus bundle: where it lives, what it contains, and the joined record."""

    scenario_id: str
    path: Path
    files: Dict[str, Path]
    bundle: ValidatedScenario


class ValidatedScenarioCorpus:
    """Writes and reloads validated-scenario bundles under a corpus root.

    The write is gated: :meth:`commit` persists a bundle only when the supplied run history
    ends in ``required_passes`` consecutive PASS results. Inject ``required_passes`` to vary the
    gate (tests use it to assert that one PASS writes nothing).
    """

    def __init__(
        self,
        root: Path | str = DEFAULT_CORPUS_DIR,
        *,
        required_passes: int = REQUIRED_CONSECUTIVE_PASSES,
    ) -> None:
        self.root = Path(root)
        self.required_passes = required_passes

    # -- gate -------------------------------------------------------------- #
    def gate_satisfied(self, runs: Sequence[ValidationResult]) -> bool:
        """Whether ``runs`` clears the two-consecutive-PASS gate for this corpus."""
        return two_consecutive_pass(runs, required=self.required_passes)

    # -- write ------------------------------------------------------------- #
    def commit(
        self,
        scenario: Scenario,
        deployment: DeploymentPlan,
        runs: Sequence[ValidationResult],
    ) -> Optional[CorpusEntry]:
        """Assemble and write the bundle iff ``runs`` clears the gate; else return ``None``.

        ``runs`` is the scenario's evaluation history in order; the final (passing) result is
        kept as the canonical validation report, and the whole streak is retained for
        provenance. ``deployment`` is the Deployment Agent's plan — its assets are written into
        the bundle so the scenario can be recreated from scratch.
        """
        runs = list(runs)
        if not self.gate_satisfied(runs):
            return None

        canonical = runs[-1]
        bundle_dir = self.root / scenario.scenario_id
        deployment_dir = bundle_dir / "deployment"
        validation_dir = bundle_dir / "validation"
        deployment_dir.mkdir(parents=True, exist_ok=True)
        validation_dir.mkdir(parents=True, exist_ok=True)

        files: Dict[str, Path] = {}

        # Deployment assets — reuse the Deployment Agent's own writer so the corpus copy is
        # byte-for-byte what the pipeline would deploy. It nests under its scenario_id.
        deployment_files = deployment.write(deployment_dir)
        for name, path in deployment_files.items():
            files[f"deployment:{name}"] = path

        # Validation artifacts.
        report_path = validation_dir / "report.json"
        report_path.write_text(_json(canonical.model_dump()), encoding="utf-8")
        files["validation:report"] = report_path

        runs_path = validation_dir / "runs.json"
        runs_path.write_text(_json([r.model_dump() for r in runs]), encoding="utf-8")
        files["validation:runs"] = runs_path

        evidence_path = validation_dir / "evidence.txt"
        evidence_path.write_text(
            "\n".join(canonical.evidence) + ("\n" if canonical.evidence else ""),
            encoding="utf-8",
        )
        files["validation:evidence"] = evidence_path

        # Player-facing scenario, zero-day details redacted.
        player_path = bundle_dir / "scenario.player.json"
        player_path.write_text(_json(scenario.player_facing_dict()), encoding="utf-8")
        files["scenario:player"] = player_path

        # The joined record — the reloadable index of the bundle. Deployment-asset paths are
        # recorded relative to the bundle so the corpus stays relocatable.
        bundle = ValidatedScenario(
            scenario=scenario,
            validation=canonical,
            deployment_artifacts=sorted(
                str(p.relative_to(bundle_dir))
                for k, p in files.items()
                if k.startswith("deployment:")
            ),
        )
        bundle_path = bundle_dir / "bundle.json"
        bundle_path.write_text(bundle.model_dump_json(indent=2) + "\n", encoding="utf-8")
        files["bundle"] = bundle_path

        readme_path = bundle_dir / "README.md"
        readme_path.write_text(_readme(scenario, canonical, runs), encoding="utf-8")
        files["readme"] = readme_path

        return CorpusEntry(
            scenario_id=scenario.scenario_id,
            path=bundle_dir,
            files=files,
            bundle=bundle,
        )

    # -- read -------------------------------------------------------------- #
    def entries(self) -> List[str]:
        """Scenario IDs currently in the corpus (directories holding a ``bundle.json``)."""
        if not self.root.exists():
            return []
        return sorted(
            child.name
            for child in self.root.iterdir()
            if child.is_dir() and (child / "bundle.json").is_file()
        )

    def load(self, scenario_id: str) -> ValidatedScenario:
        """Reload a bundle's joined record from the corpus."""
        bundle_path = self.root / scenario_id / "bundle.json"
        if not bundle_path.is_file():
            raise FileNotFoundError(f"no corpus bundle for scenario '{scenario_id}'")
        return ValidatedScenario.model_validate_json(
            bundle_path.read_text(encoding="utf-8")
        )


# --------------------------------------------------------------------------- #
# Serialization helpers                                                        #
# --------------------------------------------------------------------------- #
def _json(data) -> str:
    return json.dumps(data, indent=2, sort_keys=True) + "\n"


def _readme(
    scenario: Scenario, validation: ValidationResult, runs: Sequence[ValidationResult]
) -> str:
    """A short, human-readable provenance + redeploy note for the bundle."""
    passes = sum(1 for r in runs if r.status == "valid")
    lines = [
        f"# {scenario.name}",
        "",
        scenario.summary,
        "",
        "## Provenance",
        "",
        f"- Scenario ID: `{scenario.scenario_id}`",
        f"- Difficulty: {scenario.request.difficulty}",
        f"- Validated: {passes} consecutive PASS run(s); admitted to the corpus per the "
        "two-consecutive-PASS gate (PLAN.md §12.3).",
        f"- Deployed stack: `{validation.deployed_stack}`"
        if validation.deployed_stack
        else "- Deployed stack: (not recorded)",
        f"- Last evaluated: {validation.evaluated_at}"
        if validation.evaluated_at
        else "- Last evaluated: (not recorded)",
        "",
        "## Contents",
        "",
        "- `bundle.json` — the full scenario, canonical validation result, and asset index "
        "(reload with `ValidatedScenarioCorpus.load`).",
        "- `scenario.player.json` — the player-facing scenario, zero-day details redacted.",
        "- `deployment/` — Heat template, cloud-config selection, and per-vulnerability deploy "
        "artifacts; everything needed to redeploy.",
        "- `validation/` — the canonical report, the full passing run streak, and per-step "
        "exploit evidence.",
        "",
        "## Redeploy",
        "",
        "Point `castle-vm` at `deployment/` (the generated Heat template and `gradle.properties` "
        "select the topology and cloud-config), then rerun the Evaluation Agent to reconfirm the "
        "attack path.",
        "",
    ]
    return "\n".join(lines)
