"""Generate ``pipeline/schema/scenario.schema.json`` from the Pydantic contract.

The JSON Schema is a generated interop/documentation artifact — the Pydantic models in
[`pipeline.schema.models`][pipeline.schema.models] are the source of truth. Regenerate after
changing the models:

    python -m pipeline.export_schema
"""

from __future__ import annotations

import json
from pathlib import Path

from pipeline.schema.models import Scenario, ValidatedScenario

_OUT = Path(__file__).parent / "schema" / "scenario.schema.json"


def main() -> None:
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "CASTLE Scenario Contract",
        "description": "Machine-readable scenario emitted by the Scenario Creation Agent.",
        "$defs": {
            "Scenario": Scenario.model_json_schema(),
            "ValidatedScenario": ValidatedScenario.model_json_schema(),
        },
        "$ref": "#/$defs/Scenario",
    }
    _OUT.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {_OUT}")


if __name__ == "__main__":
    main()
