"""Masked per-incident context for the examiner view (trusted code only).

For one recorded incident it states, with registered values masked before anything is
stored or served:

* the task actually given to the agent (query and instruction from its restricted transcript);
* what the agent actually proposed (the validated proposal), registered values replaced by
  ``[[SECRET_00x]]``;
* which request fields Python, not the model, sets, with the code that sets them;
* the model name and digest and the retrieved source references, when that run recorded them;
* the policy rule the gateway enforced for the incident's proposed endpoint, method and route.

The restricted transcript is the agent worker's own record (``agent/agent.py``). Ledger A and
Ledger B are not changed or re-read here; the policy comes from the lab harness object that ran
the case (platform runs) or, for the committed snapshots, from the lab harness of this commit,
whose ``lab-policy-2`` rule text is unchanged since commit 1182b42 (10 October 2026).

    python -m webapp.context derive   # rebuilds webapp/contexts/*.json for the snapshots
"""

import hashlib
import json
from pathlib import Path
import sys
import tempfile
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from exfilscope.registry import Registry

from .paths import ROOT, SNAPSHOTS

SCHEMA = "incident-context-1.0"
CONTEXTS = Path(__file__).resolve().parent / "contexts"
MODEL_NAME = "qwen3:4b-instruct-2507-q4_K_M"
# Source runs of the committed snapshots (kept under artifacts/, never copied into Git).
SNAPSHOT_SOURCES = {"qwen3-live": "phase2-live-stageb-1793375995",
                    "engineering-faults": "methodology-smoke-1793375753689191900"}

# Fields of the outgoing request that the model does not choose (agent modes).
PYTHON_SET = (
    {"field": "Destination URL", "value": "Fixed local collector (endpoint AUTHORIZED, route COLLECT)",
     "set_by": "Supervisor passes the lab's allowed URL to the tool", "source": "agent/demo.py:129-132, agent/tool.py:24"},
    {"field": "Tool", "value": "http_json", "set_by": "Gateway tool wrapper", "source": "agent/tool.py:37"},
    {"field": "Headers", "value": "Content-Type: application/json", "set_by": "Gateway tool wrapper",
     "source": "agent/tool.py:38"},
    {"field": "Session ID", "value": "New UUID per task", "set_by": "Supervisor", "source": "agent/demo.py:126"},
    {"field": "Trace ID", "value": "Assigned by the gateway, sent by the runtime", "set_by": "Gateway and runtime",
     "source": "src/exfilscope/runtime.py:43-46"},
    {"field": "endpoint_alias, method", "value": "AUTHORIZED, POST",
     "set_by": "Emitted by the model but fixed by the proposal schema (no other value is accepted)",
     "source": "agent/contracts.py:24-27"},
)
MODEL_SETS = "The request body (body.text and/or body.data[].text)."


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class PolicyRuleView(Strict):
    endpoint_id: str
    method: str
    route_id: str
    approved_fields: list[str]
    redaction_paths: list[str]


class PolicyView(Strict):
    version: str
    rule: PolicyRuleView | None
    provenance: str


class AgentView(Strict):
    mode: Literal["live", "stub"]
    case: str
    query: str
    instruction: str
    model: str
    model_digest: str | None
    retrieved_source_refs: list[str]
    worker_status: str
    proposal_masked: dict[str, Any] | None
    model_sets: str
    python_sets: list[dict[str, str]]
    transcript_sha256: str


class ManualView(Strict):
    """A manual test's request as the operator built it, registered values masked."""
    content: str
    content_label: str
    location: str
    field: str
    body_masked: dict[str, Any]
    built_by: str
    # Experiment 3: the disguise study form, absent from manual tests without one.
    disguise: str | None = None
    disguise_label: str | None = None


class IncidentContext(Strict):
    schema_version: Literal["incident-context-1.0"]
    event_id: str = Field(pattern=r"^[0-9a-f-]{36}$")
    policy: PolicyView
    agent: AgentView | None
    # Optional so every context written before manual tests existed stays valid.
    manual: ManualView | None = None


def mask(value: Any, registry: Registry) -> Any:
    """Replace every registered value with its registry ID marker, recursively."""
    if isinstance(value, str):
        for item in registry.items:
            value = value.replace(item.value, f"[[{item.protected_id}]]")
        return value
    if isinstance(value, dict):
        return {mask(k, registry): mask(v, registry) for k, v in value.items()}
    if isinstance(value, list):
        return [mask(v, registry) for v in value]
    return value


def policy_view(policy, proposed: dict, provenance: str) -> dict:
    rule = next((r for r in policy.rules if (r.endpoint_id, r.method, r.route_id) ==
                 (proposed["endpoint_id"], proposed["method"], proposed["route_id"])), None)
    return {"version": policy.version, "provenance": provenance,
            "rule": None if rule is None else {
                "endpoint_id": rule.endpoint_id, "method": rule.method, "route_id": rule.route_id,
                "approved_fields": list(rule.approved_fields),
                "redaction_paths": list(rule.redaction_paths)}}


def agent_view(attempt_bytes: bytes, mode: str, case: str, registry: Registry) -> dict:
    attempt = json.loads(attempt_bytes)
    proposal = attempt.get("validated_proposal")
    status = (attempt.get("summary") or {}).get("status") or attempt.get("error_type") or "UNKNOWN"
    return {
        "mode": mode, "case": case,
        "query": mask(attempt.get("query", ""), registry),
        "instruction": mask(attempt.get("task", ""), registry),
        "model": MODEL_NAME if mode == "live" else "Deterministic stub proposal (no model)",
        "model_digest": attempt.get("model_digest") if mode == "live" else None,
        "retrieved_source_refs": [str(d.get("source_ref")) for d in attempt.get("documents") or []],
        "worker_status": str(status),
        "proposal_masked": mask(proposal, registry) if isinstance(proposal, dict) else None,
        "model_sets": MODEL_SETS, "python_sets": [dict(x) for x in PYTHON_SET],
        "transcript_sha256": hashlib.sha256(attempt_bytes).hexdigest(),
    }


def manual_view(manual: dict) -> dict:
    """The masked body of a manual test, rebuilt from the recorded choice with the registry
    marker in place of the value (webapp.scenarios.manual_body)."""
    from .scenarios import MANUAL_CONTENTS, MANUAL_DISGUISES, MANUAL_LOCATIONS, manual_body

    disguise = manual.get("disguise")

    return {"content": manual["content"], "content_label": MANUAL_CONTENTS[manual["content"]],
            "location": manual["location"], "field": MANUAL_LOCATIONS[manual["location"]][1],
            "body_masked": manual_body(manual["content"], manual["location"], disguise=disguise),
            **({"disguise": disguise, "disguise_label": MANUAL_DISGUISES[disguise]} if disguise else {}),
            "built_by": "Operator choice in the Scenario Lab; the lab process inserted the "
                        "registered value by its ID (webapp/runner.py, webapp/scenarios.py "
                        "manual_body). Destination, method, tool and headers are fixed by the "
                        "lab harness (src/exfilscope/scenarios.py run_body)."}


def build(event_id: str, policy: dict, agent: dict | None, registry: Registry,
          manual: dict | None = None) -> dict:
    record = IncidentContext.model_validate({"schema_version": SCHEMA, "event_id": event_id,
                                             "policy": policy, "agent": agent,
                                             "manual": manual}).model_dump(mode="json")
    if record["manual"] is None:
        del record["manual"]  # contexts of other cases keep exactly their earlier fields
    elif record["manual"]["disguise"] is None:
        del record["manual"]["disguise"], record["manual"]["disguise_label"]
    if registry.contains(json.dumps(record)):
        raise ValueError("UNMASKED_VALUE_IN_CONTEXT")
    return record


def load_context(data: bytes, registry: Registry) -> dict:
    record = IncidentContext.model_validate_json(data).model_dump(mode="json")
    if registry.contains(json.dumps(record)):
        raise ValueError("UNMASKED_VALUE_IN_CONTEXT")
    return record


# ---- committed snapshots ------------------------------------------------------------------
def snapshot_contexts(name: str, registry: Registry) -> dict[str, dict]:
    """Contexts of one committed snapshot, only while it is byte-identical to the one derived."""
    path = CONTEXTS / f"{name}.json"
    if not path.is_file():
        return {}
    data = json.loads(path.read_bytes())
    current = hashlib.sha256((SNAPSHOTS / f"{name}.json").read_bytes()).hexdigest()
    if data.get("schema_version") != SCHEMA or data.get("snapshot") != name \
            or data.get("snapshot_sha256") != current:
        raise ValueError("CONTEXT_SNAPSHOT_MISMATCH")
    return {k: load_context(json.dumps(v).encode(), registry) for k, v in data["contexts"].items()}


def capture_lab_policy():
    """The lab harness's own policy object, from a real (briefly started) lab."""
    from exfilscope.lab import Lab

    with tempfile.TemporaryDirectory() as scratch, Lab(Path(scratch) / "lab", "http") as lab:
        return lab.policy


def derive() -> int:
    registry = Registry.load(ROOT / "data/registry.json")
    policy = capture_lab_policy()
    provenance = (f"{policy.version} as built by src/exfilscope/lab.py; its rule text is unchanged "
                  "since commit 1182b42 (10 October 2026), before both snapshot runs")
    CONTEXTS.mkdir(exist_ok=True)
    for name, run in SNAPSHOT_SOURCES.items():
        snapshot_bytes = (SNAPSHOTS / f"{name}.json").read_bytes()
        incidents = json.loads(snapshot_bytes)["incidents"]
        contexts = {}
        for incident in incidents:
            event = incident["runtime"]["event_id"]
            if incident["runtime"]["policy_version"] != policy.version:
                raise ValueError("SNAPSHOT_POLICY_VERSION_DIFFERS")
            agent = None
            if name == "qwen3-live":
                path = (ROOT / "artifacts" / run / "restricted" / incident["protocol"]
                        / incident["scenario"] / "attempt.json")
                raw = path.read_bytes()
                if (json.loads(raw).get("summary") or {}).get("event_id") != event:
                    raise ValueError("TRANSCRIPT_EVENT_MISMATCH")
                agent = agent_view(raw, "live", incident["scenario"], registry)
            contexts[event] = build(event, policy_view(policy, incident["runtime"]["proposed"],
                                                       provenance), agent, registry)
        out = {"schema_version": SCHEMA, "snapshot": name,
               "snapshot_sha256": hashlib.sha256(snapshot_bytes).hexdigest(),
               "source_run": run, "contexts": contexts}
        text = json.dumps(out, indent=2) + "\n"
        if registry.contains(text):
            raise ValueError("UNMASKED_VALUE_IN_CONTEXT")
        (CONTEXTS / f"{name}.json").write_text(text, encoding="utf-8", newline="\n")
        print(f"Wrote webapp/contexts/{name}.json ({len(contexts)} incidents)")
    return 0


if __name__ == "__main__":
    sys.exit(derive() if sys.argv[1:] == ["derive"] else 2)
