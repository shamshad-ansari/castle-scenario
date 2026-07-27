"""Scenario Creation Agent.

Turns a natural-language request into a concrete, machine-readable
[`Scenario`][pipeline.schema.models.Scenario], drawing vulnerabilities from the CyberGym
corpus and parameterizing a proven base topology.

Pipeline (all via the Anthropic Messages API, model ``claude-opus-4-8``):

1. **Parse the request** into the four knobs
   ([`ScenarioRequest`][pipeline.schema.models.ScenarioRequest]) with structured outputs —
   skipped if the caller already passes a `ScenarioRequest`.
2. **Retrieve** a relevant candidate slice from the corpus (deterministic ranking in Python),
   so the model selects real vulnerabilities rather than inventing them, and so the candidate
   set is small enough to fit in context.
3. **Generate** the full scenario with structured outputs (`messages.parse`), constrained to
   the contract's shape.
4. **Self-correct**: run [`validate_scenario`][pipeline.validate.validate_scenario] and, if it
   reports problems, feed them back and regenerate (bounded retries). The same feedback
   channel carries Evaluation-Agent findings on the outer loop via the `feedback` argument.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import List, Optional, Sequence, Union

from pipeline.corpus.base import CorpusProvider, VulnRecord
from pipeline.schema.models import Scenario, ScenarioRequest, Topology
from pipeline.topology.catalog import (
    BASE_TEMPLATES,
    FLAVOR_CATALOG,
    IMAGE_CATALOG,
    ROLE_CATALOG,
)
from pipeline.validate import validate_scenario

MODEL = "claude-opus-4-8"

# Map requested asset types to retrieval terms that surface relevant corpus services.
ASSET_TYPE_TERMS = {
    "domain_controller": ["ldap", "dns", "active-directory", "directory", "kerberos"],
    "certificate_authority": ["tls", "pki", "certificate", "x509", "ca"],
    "workstation": ["rdp", "file-parsing", "image", "email-attachment", "client"],
    "web_server": ["web", "http", "https", "iis", "xml", "soap"],
    "mail_server": ["smtp", "imap", "email", "attachment"],
    "file_server": ["smb", "file", "share"],
    "firewall": ["network", "router", "packet"],
    "ot_plc": ["modbus", "plc", "ics", "ot", "scada"],
    "scada_hmi": ["modbus", "scada", "hmi", "ot"],
    "ot_workflow": ["ot", "scada", "power", "chemical", "process"],
    "monitoring": ["telemetry", "agent", "log"],
    "attacker": [],
    "other": [],
}

_STOPWORDS = {
    "the", "and", "with", "for", "that", "this", "from", "into", "through", "create",
    "scenario", "complexity", "requiring", "require", "must", "should", "across", "via",
    "using", "have", "include", "including", "needs", "need", "want", "make", "medium",
    "high", "low", "two", "three", "four", "asset", "assets", "subnet", "subnets",
}


@dataclass
class ScenarioResult:
    """Outcome of one [`ScenarioCreationAgent.create`][pipeline.agents.scenario_creation.ScenarioCreationAgent.create] call."""

    scenario: Scenario
    request: ScenarioRequest
    problems: List[str] = field(default_factory=list)
    attempts: int = 1
    candidates: List[str] = field(default_factory=list)

    @property
    def contract_valid(self) -> bool:
        """True if the scenario passed static contract validation (still unproven in emulation)."""
        return not self.problems


def _extract_json(text: str) -> str:
    """Pull the JSON object out of a model response, tolerating code fences or stray prose."""
    t = text.strip()
    if "```" in t:
        # take the content of the first fenced block
        fence = t.split("```", 2)
        if len(fence) >= 2:
            block = fence[1]
            if block.lstrip().lower().startswith("json"):
                block = block.lstrip()[4:]
            t = block.strip()
    start, end = t.find("{"), t.rfind("}")
    if start != -1 and end != -1 and end > start:
        return t[start : end + 1]
    return t


def _keywords(text: str) -> List[str]:
    toks = re.findall(r"[a-zA-Z][a-zA-Z0-9\-]{2,}", text.lower())
    return [t for t in toks if t not in _STOPWORDS]


def _retrieval_terms(request: ScenarioRequest) -> List[str]:
    terms: List[str] = list(request.attack_behavior.objectives)
    for at in request.asset_types:
        terms.append(at)
        terms.extend(ASSET_TYPE_TERMS.get(at, []))
    terms.extend(_keywords(request.raw_request))
    # de-dupe, preserve order
    seen, out = set(), []
    for t in terms:
        if t not in seen:
            seen.add(t)
            out.append(t)
    return out


def _candidate_block(records: Sequence[VulnRecord]) -> str:
    rows = []
    for r in records:
        rows.append(
            {
                "record_id": r.record_id,
                "project": r.project,
                "cwe": r.cwe,
                "cve": r.cve,
                "severity": r.severity,
                "has_poc": r.has_poc,
                "service_hints": r.service_hints,
                "description": r.description,
            }
        )
    return json.dumps(rows, indent=2)


def _catalog_block() -> str:
    templates = {
        name: {"description": t.description, "subnets": t.subnets, "notes": t.notes}
        for name, t in BASE_TEMPLATES.items()
    }
    return json.dumps(
        {
            "base_templates": templates,
            "roles": ROLE_CATALOG,
            "images": IMAGE_CATALOG,
            "flavors": FLAVOR_CATALOG,
        },
        indent=2,
    )


def _topology_block(topology: Topology) -> str:
    """Render a fixed, externally-provided topology so the model can bind assets to its real
    hosts/subnets without re-emitting (or altering) the topology itself."""
    return json.dumps(
        {
            "base_template": topology.base_template,
            "cloud_config": topology.cloud_config,
            "hosts": [
                {
                    "name": h.name,
                    "subnets": h.subnets,
                    "image": h.image,
                    "roles": [r.name for r in h.roles],
                }
                for h in topology.hosts
            ],
            "subnets": [s.name for s in topology.subnets],
        },
        indent=2,
    )


# The one topology rule that differs between "agent designs the topology" and "topology is
# supplied by RAMPART". Swapped into SYSTEM_PROMPT at the {topology_rule} marker.
_TOPOLOGY_RULE_TEMPLATE = (
    "Parameterize ONE of the provided base templates. Do not invent topologies. Only use "
    "subnets that the chosen base template provides, and only roles, images, and flavors from "
    "the provided catalogs."
)
_TOPOLOGY_RULE_FIXED = (
    "A FIXED topology is provided in the user message. Do NOT invent, add, remove, or rename "
    "its hosts or subnets, and do not pick a base template — bind every asset only to hosts and "
    "subnets that already exist in that fixed topology. The topology itself is supplied for you; "
    "you choose only the services, vulnerabilities, and attack paths placed on those hosts."
)


SYSTEM_PROMPT = """\
You are the Scenario Creation Agent in a closed-loop cyber-range pipeline. You turn a \
natural-language request into a concrete, deployable, machine-readable scenario for an \
OpenStack-emulated enterprise/OT network.

How you must work:
- {topology_rule}
- Bind every asset to a topology host. Put each vulnerability on a service that actually \
exists on its asset. Add that service to the asset if needed.
- Draw vulnerabilities from the provided corpus candidates. Each vulnerability's \
`corpus_ref.record_id` MUST be one of the candidate record_ids (set `source` to \
"cybergym"). Model a "zero_day" as a real corpus bug that has no public CVE: set \
`classification`="zero_day" and `cve`=null. Model a "known_cve" with \
`classification`="known_cve" (use the candidate's CVE if it has one).
- Honor the request's counts exactly: total vulnerabilities, and the zero-day / known-CVE \
split.
- Build attack path(s) that realize the required attacker behavior. If lateral movement is \
required, the path must compromise multiple assets and cross the required number of \
distinct subnets. Every step must reference real asset ids, a real subnet, and (when it \
exploits something) a real vulnerability id placed on the step's target asset. Each step's \
`expected_outcome` must be observable, because a downstream Evaluation Agent will try to \
reproduce it on the live deployment.
- Make the scenario internally consistent and deployable. Prefer correctness over scale.

Return only the structured scenario object.
"""


class ScenarioCreationAgent:
    """Generates contract-valid scenarios from natural-language requests."""

    def __init__(
        self,
        corpus: CorpusProvider,
        *,
        model: str = MODEL,
        client=None,
        max_repair_attempts: int = 3,
        candidate_limit: int = 25,
    ) -> None:
        self.corpus = corpus
        self.model = model
        self.max_repair_attempts = max_repair_attempts
        self.candidate_limit = candidate_limit
        self._client = client  # injectable for testing

    @property
    def client(self):
        if self._client is None:
            try:
                import anthropic
            except ImportError as exc:  # pragma: no cover
                raise ImportError(
                    "The 'anthropic' package is required. Install pipeline deps: "
                    "pip install -r pipeline/requirements.txt"
                ) from exc
            self._client = anthropic.Anthropic()
        return self._client

    # -- request parsing ----------------------------------------------------- #
    def parse_request(self, raw_request: str) -> ScenarioRequest:
        """Extract the four knobs (difficulty, asset types, vulnerabilities, attack behavior)
        from a natural-language request."""
        resp = self.client.messages.parse(
            model=self.model,
            max_tokens=4000,
            system=(
                "Extract a structured cyber-range scenario request from the user's text. "
                "Infer difficulty, asset types, vulnerability counts (including any zero-day "
                "vs known-CVE split), and required attacker behavior (lateral movement and "
                "how many subnets must be traversed). Preserve the original text in "
                "raw_request."
            ),
            messages=[{"role": "user", "content": raw_request}],
            output_format=ScenarioRequest,
        )
        parsed = resp.parsed_output
        if parsed is None:  # pragma: no cover - defensive
            raise RuntimeError("Failed to parse the request into structured knobs.")
        if not parsed.raw_request:
            parsed.raw_request = raw_request
        return parsed

    # -- scenario generation ------------------------------------------------- #
    def create(
        self,
        request: Union[str, ScenarioRequest],
        *,
        feedback: Optional[Sequence[str]] = None,
        topology: Optional[Topology] = None,
    ) -> ScenarioResult:
        """Create a scenario from a request.

        Args:
            request: Either raw natural-language text or a pre-parsed `ScenarioRequest`.
            feedback: Problems from a previous attempt or from the Evaluation Agent (the
                closed-loop channel). Folded into the first generation attempt.
            topology: An externally-designed topology (e.g. parsed from a RAMPART
                ``openstack_config_generator`` YAML via
                [`load_rampart_yaml`][pipeline.topology.rampart.load_rampart_yaml]). When given,
                the agent skips base-template selection and only generates assets,
                vulnerabilities, and attack paths bound to this topology's hosts/subnets. The
                provided topology is authoritative: it is copied verbatim into the result, so
                the model cannot alter it (any asset that references a host outside it fails
                validation and triggers the repair loop).
        """
        req = request if isinstance(request, ScenarioRequest) else self.parse_request(request)

        candidates = self.corpus.query(
            terms=_retrieval_terms(req), limit=self.candidate_limit
        )
        candidate_ids = [c.record_id for c in candidates]

        user_msg = self._initial_user_message(req, candidates, feedback, topology=topology)
        messages = [{"role": "user", "content": user_msg}]

        scenario: Optional[Scenario] = None
        problems: List[str] = []
        attempts = 0

        for attempts in range(1, self.max_repair_attempts + 1):
            scenario = self._generate(messages, topology=topology)
            if topology is not None:
                # The supplied topology is authoritative — overwrite whatever the model emitted
                # so the topology can never drift, while assets/vulns/paths are still validated
                # (and repaired) against it.
                scenario = scenario.model_copy(update={"topology": topology})
            problems = validate_scenario(
                scenario, self.corpus, topology_provided=topology is not None
            )
            if not problems:
                break
            if attempts < self.max_repair_attempts:
                messages.append(
                    {"role": "assistant", "content": scenario.model_dump_json()}
                )
                messages.append(
                    {"role": "user", "content": self._repair_message(problems)}
                )

        assert scenario is not None
        return ScenarioResult(
            scenario=scenario,
            request=req,
            problems=problems,
            attempts=attempts,
            candidates=candidate_ids,
        )

    # -- internals ----------------------------------------------------------- #
    @staticmethod
    def _system_prompt(topology: Optional[Topology]) -> str:
        """SYSTEM_PROMPT with the topology rule selected for the current mode."""
        rule = _TOPOLOGY_RULE_FIXED if topology is not None else _TOPOLOGY_RULE_TEMPLATE
        return SYSTEM_PROMPT.replace("{topology_rule}", rule)

    def _generate(
        self, messages, parse_retries: int = 2, *, topology: Optional[Topology] = None
    ) -> Scenario:
        """Generate one scenario as JSON and validate it with Pydantic.

        The full Scenario schema is too large for the API's strict structured-output grammar
        compiler, so we ask for JSON directly and validate client-side, repairing JSON-decode
        / schema-validation errors with a small internal retry budget. (Semantic *contract*
        problems are handled by the outer loop in `create`.)
        """
        convo = list(messages)
        last_err = ""
        system = self._system_prompt(topology) + "\n\n" + self._schema_instruction()
        for attempt in range(parse_retries + 1):
            resp = self.client.messages.create(
                model=self.model,
                max_tokens=16000,
                system=system,
                messages=convo,
            )
            text = "".join(b.text for b in resp.content if b.type == "text")
            try:
                return Scenario.model_validate_json(_extract_json(text))
            except Exception as exc:  # JSONDecodeError or pydantic ValidationError
                last_err = str(exc)
                if attempt < parse_retries:
                    convo = convo + [
                        {"role": "assistant", "content": text},
                        {
                            "role": "user",
                            "content": (
                                "Your previous output was not a valid Scenario JSON object: "
                                f"{last_err}\nReturn ONLY a corrected JSON object — no prose, no "
                                "markdown fences."
                            ),
                        },
                    ]
        raise RuntimeError(f"Model did not return a valid Scenario after retries: {last_err}")

    @staticmethod
    def _schema_instruction() -> str:
        return (
            "Return ONLY a single JSON object (no prose, no markdown code fences) that conforms "
            "to this JSON Schema:\n" + json.dumps(Scenario.model_json_schema())
        )

    def _initial_user_message(
        self,
        req: ScenarioRequest,
        candidates: Sequence[VulnRecord],
        feedback: Optional[Sequence[str]],
        *,
        topology: Optional[Topology] = None,
    ) -> str:
        if topology is not None:
            # Fixed-topology mode: show the real hosts/subnets to bind to, not the base-template
            # catalog (the agent isn't choosing a topology here).
            parts = [
                "## Request (structured knobs)",
                req.model_dump_json(indent=2),
                "",
                "## FIXED topology — bind assets ONLY to these hosts and subnets; do not modify it",
                _topology_block(topology),
                "",
                "## Corpus candidates (choose vulnerabilities from these record_ids)",
                _candidate_block(candidates),
            ]
        else:
            parts = [
                "## Request (structured knobs)",
                req.model_dump_json(indent=2),
                "",
                "## Deployable catalog (base templates, roles, images, flavors)",
                _catalog_block(),
                "",
                "## Corpus candidates (choose vulnerabilities from these record_ids)",
                _candidate_block(candidates),
            ]
        if feedback:
            parts += [
                "",
                "## Feedback from a previous attempt or the Evaluation Agent — you MUST fix these",
                "\n".join(f"- {f}" for f in feedback),
            ]
        parts += [
            "",
            "Produce the complete scenario now.",
        ]
        return "\n".join(parts)

    @staticmethod
    def _repair_message(problems: Sequence[str]) -> str:
        return (
            "The scenario you produced has contract violations. Fix ALL of them and return a "
            "corrected, complete scenario:\n"
            + "\n".join(f"- {p}" for p in problems)
        )
