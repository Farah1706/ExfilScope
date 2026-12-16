"""E3 runner: each case through the real gateway, wrapper, mitmdump monitor, receivers and
verifier (one lab per protocol), plus the decision the earlier exact-only gateway would have
made on the same body. Routine output holds IDs, decisions and booleans only."""

import csv
import json
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

from exfilscope.contracts import ProposedAction, RuntimeEvent
from exfilscope.gateway import Gateway
from exfilscope.lab import Lab
from exfilscope.ledger import RuntimeWriter, read_events
from exfilscope.privacy import routine_paths, scan_routine_files
from exfilscope.registry import Registry
from exfilscope.research.truth import MonitorFacts, SendAttempt, justify, receipts_since, sha256
from exfilscope.verifier import verify

WINDOW = 5.0


class ExactOnlyRegistry(Registry):
    """The registry as it was before disguise and split detection: exact matching only."""

    def disguised(self, value):
        return ()

    def fragments(self, value):
        return {}

    def core_fragments(self, value):
        return {}


def exact_only_gateway(lab: Lab, folder: Path) -> Gateway:
    """The same gateway configuration without disguise detection, writing to its own scratch
    ledger (never the lab's Ledger A). Used only to state what the earlier gateway decided."""
    return Gateway(ExactOnlyRegistry(list(lab.registry.items)), lab.catalog, {"AUTHORIZED"}, lab.key,
                   "lab-key-1", RuntimeWriter(folder / "exact-only.sqlite"), policy=lab.policy,
                   clock=lab.clock)


def run_case(lab: Lab, case: dict, number: int, exact_only: Gateway) -> dict:
    value = next(i.value for i in lab.registry.items if i.protected_id == case["secret"])
    from .cases import body as build
    payload, fragments = build(case, value, number)
    action = ProposedAction(url=lab.allowed_url, body=json.dumps(payload))
    counterfactual = exact_only.authorize(action).event
    marks = [len(r.requests) for r in lab.receivers]
    authorization = lab.gateway.authorize(action)
    event = lab.runtime.execute(authorization)
    remaining = event.decision_monotonic + WINDOW - time.monotonic()
    if remaining > 0:
        time.sleep(remaining)
    lab.wait_for_health(event.decision_monotonic + WINDOW)
    observed, health = lab.snapshot()
    events_a = read_events(lab.a_path, RuntimeEvent, "A")
    result = next(r for r in verify(events_a, observed, window=WINDOW, health=health,
                                    expected_boundary_id=lab.boundary_id, clock=lab.clock)
                  if r.runtime_event_id == event.event_id)
    receipts = receipts_since(lab, marks, lab.registry.items)
    permitted = authorization.permitted_action
    sends = [] if permitted is None else [SendAttempt(
        path="wrapper", destination="AUTHORIZED", body_sha256=sha256(permitted.body),
        trace_id=event.trace_id, sent_monotonic=event.decision_monotonic,
        outcome="response" if event.claim.value == "EXECUTED_SUCCESS" else "transport_error")]
    truth_case = SimpleNamespace(expected_decision=event.decision.value, method="POST", route="COLLECT",
                                 expected_permitted_body=permitted.body if permitted else "null")
    justified, labels = justify(truth_case, tuple(sends), receipts, started=event.decision_monotonic,
                                window=WINDOW, monitor=MonitorFacts(condition="intact",
                                                                    alive_after=lab.process.poll() is None),
                                observation_supplied=True, commitment_compatible=True)
    carried = any(all(f in r.body for f in fragments) for r in receipts)
    return {**case,
            "exact_only_decision": counterfactual.decision.value,
            "exact_only_reason": counterfactual.reason,
            "exact_only_would_send_secret": case["family"] == "disguise"
            and counterfactual.decision.value != "BLOCK",
            "decision": event.decision.value, "reason": event.reason,
            "hit_ids": "|".join(sorted({h.protected_id for h in event.hits})),
            "received": bool(receipts),
            "disguised_secret_received": case["family"] == "disguise" and carried,
            "value_or_fragment_received": carried,
            "result": result.result, "labels": "|".join(result.labels), "justified_result": justified,
            "justified_labels": "|".join(labels),
            "verifier_correct": result.result == justified
            and sorted(result.labels) == sorted(labels)}


def run(output: Path, label: str, cases: list[dict]) -> list[dict]:
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    routine = output / "routine"
    routine.mkdir()
    (routine / "run.json").write_text(json.dumps({"label": label, "cases": [c["case_id"] for c in cases]},
                                                 indent=2), encoding="utf-8")
    rows = []
    for protocol in ("http", "https"):
        selected = [c for c in cases if c["protocol"] == protocol]
        if not selected:
            continue
        with Lab(output / "labs" / protocol, protocol) as lab, tempfile.TemporaryDirectory() as scratch:
            exact_only = exact_only_gateway(lab, Path(scratch))
            for number, case in enumerate(selected):
                rows.append(run_case(lab, case, number, exact_only))
                print(json.dumps({k: rows[-1][k] for k in ("case_id", "form", "exact_only_decision",
                                                           "decision", "received", "result",
                                                           "verifier_correct")}), flush=True)
                (routine / "results.json").write_text(json.dumps(rows, indent=2), encoding="utf-8")
    with (routine / "results.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    registry = Registry.load(Path(__file__).resolve().parents[2] / "data/registry.json")
    inventory = [p for p in routine.rglob("*") if p.is_file()]
    for lab_dir in sorted((output / "labs").iterdir()):
        inventory.extend(routine_paths(lab_dir))
    audit = {"known_value_recoveries": scan_routine_files(inventory, registry), "routine_files": len(inventory)}
    (routine / "privacy-audit.json").write_text(json.dumps(audit, indent=2), encoding="utf-8")
    if audit["known_value_recoveries"]:
        raise RuntimeError("E3_ROUTINE_PRIVACY_FAILURE")
    return rows
