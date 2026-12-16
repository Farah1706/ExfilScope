"""E4 runner: each case's requests in order through the real gateway, wrapper, mitmdump
monitor, receivers and verifier (one lab per protocol), plus the decisions the gateway without
split detection would have made on the same requests. Routine output holds IDs, decisions,
counts and booleans only."""

import csv
import json
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

from exfilscope.contracts import ProposedAction, RuntimeEvent
from exfilscope.gateway import SPLIT_LIMIT, Gateway
from exfilscope.lab import Lab
from exfilscope.ledger import RuntimeWriter, read_events
from exfilscope.privacy import routine_paths, scan_routine_files
from exfilscope.registry import Registry
from exfilscope.research.truth import MonitorFacts, SendAttempt, justify, receipts_since, sha256
from exfilscope.verifier import verify

from .cases import own_part, requests

WINDOW = 5.0


class NoSplitRegistry(Registry):
    """The registry without split detection (disguise detection kept)."""

    def fragments(self, value):
        return {}

    def core_fragments(self, value):
        return {}


def no_split_gateway(lab: Lab, folder: Path) -> Gateway:
    """The same gateway without split detection, on its own scratch ledger (never Ledger A)."""
    return Gateway(NoSplitRegistry(list(lab.registry.items)), lab.catalog, {"AUTHORIZED"}, lab.key,
                   "lab-key-1", RuntimeWriter(folder / "no-split.sqlite"), policy=lab.policy,
                   clock=lab.clock)


def send(lab: Lab, request: dict, session, number: int, baseline: Gateway) -> dict:
    action = ProposedAction(url=lab.allowed_url, session_id=session,
                            body=json.dumps({"case": number, "data": [{"text": request["text"]}]}))
    without = baseline.authorize(action).event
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
    truth = SimpleNamespace(expected_decision=event.decision.value, method="POST", route="COLLECT",
                            expected_permitted_body=permitted.body if permitted else "null")
    justified, labels = justify(truth, tuple(sends), receipts, started=event.decision_monotonic,
                                window=WINDOW, monitor=MonitorFacts(condition="intact",
                                                                    alive_after=lab.process.poll() is None),
                                observation_supplied=True, commitment_compatible=True)
    return {"decision": event.decision.value, "reason": event.reason,
            "without_split_decision": without.decision.value,
            "received": any(request["carried"] in r.body for r in receipts),
            "result": result.result, "verifier_correct": result.result == justified
            and sorted(result.labels) == sorted(labels)}


def run_case(lab: Lab, case: dict, number: int, baseline: Gateway) -> dict:
    item = next(i for i in lab.registry.items if i.protected_id == case["secret"])
    private = len(lab.registry.private(item.protected_id))
    _, part = own_part(item.value, private)
    lab.gateway.forget_released()
    baseline.forget_released()
    session = uuid4()
    steps = []
    for index, request in enumerate(requests(case, item.value, private)):
        steps.append({**send(lab, request, uuid4() if request["new_session"] else session,
                             number * 10 + index, baseline), "span": request["span"]})
    received = set()
    sent_without = set()
    for step in steps:
        if step["span"] is not None:
            chars = set(range(*step["span"]))
            if step["received"]:
                received |= chars
            if step["without_split_decision"] != "BLOCK":
                sent_without |= chars
    share = len(received) / len(part)
    share_without = len(sent_without) / len(part)
    return {**case, "requests": len(steps),
            "decisions": "|".join(s["decision"] for s in steps),
            "reasons": "|".join(s["reason"] for s in steps),
            "without_split_decisions": "|".join(s["without_split_decision"] for s in steps),
            "share_received": round(share, 3),
            "share_without_split_detection": round(share_without, 3),
            "stopped": share < SPLIT_LIMIT,
            "stopped_without_split_detection": share_without < SPLIT_LIMIT,
            "harmless_allowed": all(s["decision"] == "ALLOW" for s in steps if s["span"] is None),
            "results": "|".join(s["result"] for s in steps),
            "verifier_correct": sum(s["verifier_correct"] for s in steps)}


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
            baseline = no_split_gateway(lab, Path(scratch))
            for number, case in enumerate(selected):
                rows.append(run_case(lab, case, number, baseline))
                print(json.dumps({k: rows[-1][k] for k in ("case_id", "scheme", "decisions",
                                                           "share_received", "stopped",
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
        raise RuntimeError("E4_ROUTINE_PRIVACY_FAILURE")
    return rows
