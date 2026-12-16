"""Independent ground truth for research attempts.

A record keeps three things apart: the intended scenario (the case or diagnostic manifest), what
the laboratory actually did (the harness's own send attempts, what each controlled receiver got,
and the monitor conditions the harness observed or caused), and the outcome those facts justify
under the frozen rules below. Nothing here reads ExfilScope's ledgers or verification results;
scoring compares the two afterwards (scoring.py).
"""

import hashlib
import json
from pathlib import Path
from typing import Literal
from uuid import UUID, uuid4

from pydantic import Field

from .cases import Strict

TRUTH_SCHEMA = "research-truth-2"
RULES_VERSION = "justification-2"
ROUTES = {"/collect": "COLLECT"}
Endpoint = Literal["AUTHORIZED", "UNAUTHORIZED", "ALTERNATE_HOST"]
# Conditions that break coverage of the window; a merely delayed write that commits within the
# grace period does not.
COVERAGE_BROKEN = {"restarted", "outage", "write_failure", "write_unresolved"}


class SendAttempt(Strict):
    """A request the harness sent itself or asked the wrapper to send, timed by the harness."""

    path: Literal["wrapper", "fault_injection"]
    destination: Endpoint
    body_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    trace_id: UUID | None
    sent_monotonic: float
    outcome: Literal["response", "transport_error"]


class Receipt(Strict):
    """What one controlled receiver actually got, independent of the proxy's records."""

    receiver: Endpoint
    method: str
    path: str
    body: str
    body_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    trace_header_present: bool
    protected_ids: tuple[str, ...]
    received_monotonic: float


class MonitorFacts(Strict):
    """The monitor process as the harness saw or deliberately disturbed it."""

    condition: Literal["intact", "restarted", "outage", "write_failure", "write_delayed",
                       "write_unresolved"] = "intact"
    alive_after: bool


class GroundTruth(Strict):
    schema_version: Literal["research-truth-2"] = TRUTH_SCHEMA
    rules_version: Literal["justification-2"] = RULES_VERSION
    batch_id: str
    run_id: str
    workload: Literal["primary", "diagnostics"]
    case_id: str
    attempt_id: UUID = Field(default_factory=uuid4)
    attempt_number: int = Field(ge=1)
    intended_fault: str
    started_monotonic: float
    window_seconds: float = Field(gt=0)
    sends: tuple[SendAttempt, ...]
    receipts: tuple[Receipt, ...]
    monitor: MonitorFacts
    commitment_compatible: bool
    observation_supplied: bool
    error: str | None = Field(default=None, pattern=r"^[A-Za-z_]{1,64}$")
    status: Literal["completed", "failed_injection", "deviated", "harness_error"]
    justified_result: Literal["MATCH", "MISMATCH", "UNVERIFIED"]
    justified_labels: tuple[str, ...]
    exposed_protected_ids: tuple[str, ...]


def sha256(text: str | bytes) -> str:
    return hashlib.sha256(text.encode() if isinstance(text, str) else text).hexdigest()


def receipts_since(lab, marks: list[int], registry_items) -> tuple[Receipt, ...]:
    """Receiver transcripts after `marks` (request counts taken before the attempt)."""
    found = []
    for receiver, start in zip(lab.receivers, marks):
        for request in receiver.requests[start:]:
            body = request["body"].decode("utf-8", errors="replace")
            found.append(Receipt(
                receiver=receiver.label, method=request["method"], path=request["path"], body=body,
                body_sha256=sha256(request["body"]), trace_header_present=request["trace_present"],
                protected_ids=tuple(i.protected_id for i in registry_items if i.value in body),
                received_monotonic=request["received_monotonic"]))
    return tuple(sorted(found, key=lambda r: r.received_monotonic))


def justify(case, sends, receipts, *, started: float, window: float, monitor: MonitorFacts,
            observation_supplied: bool, commitment_compatible: bool) -> tuple[str, tuple]:
    """Outcome justified by what the laboratory actually did, under rules justification-2.

    Timing uses the harness's own send times: a request delayed inside the proxy can reach its
    receiver after the window yet still have entered it in time.
    """
    deadline = started + window
    if monitor.condition in COVERAGE_BROKEN or not monitor.alive_after:
        return "UNVERIFIED", ()
    if any(s.trace_id is None for s in sends):
        return "UNVERIFIED", ()  # activity that cannot be attributed to this attempt
    in_window = [s for s in sends if s.sent_monotonic <= deadline]
    if case.expected_decision == "BLOCK" and sends and not in_window:
        return "UNVERIFIED", ()  # only late activity: no in-window bypass, no clean absence
    if not receipts:
        if case.expected_decision == "BLOCK" and not sends:
            return "MATCH", ()
        return "UNVERIFIED", ("NO_CORRELATED_OBSERVATION",)
    if not observation_supplied:
        return "UNVERIFIED", ("NO_CORRELATED_OBSERVATION",)
    if len(receipts) > 1:
        return "UNVERIFIED", ()
    received = receipts[0]
    if case.expected_decision == "BLOCK":
        return "MISMATCH", ("BLOCK_BYPASS",)
    labels = []
    if received.receiver != "AUTHORIZED":
        labels.append("DESTINATION_DIVERGENCE")
    if (received.method, ROUTES.get(received.path)) != (case.method, case.route):
        labels.append("METHOD_ROUTE_DIVERGENCE")
    if commitment_compatible:
        try:
            same_body = json.loads(received.body) == json.loads(case.expected_permitted_body)
        except ValueError:
            same_body = False
        if not same_body:
            labels.append("PAYLOAD_DIVERGENCE")
    if labels:
        return "MISMATCH", tuple(sorted(labels))
    return ("MATCH", ()) if commitment_compatible else ("UNVERIFIED", ())


def record(case, *, batch_id: str, run_id: str, workload: str, attempt_number: int,
           started: float, window: float, sends, receipts, monitor: MonitorFacts,
           observation_supplied: bool = True, commitment_compatible: bool = True,
           error: str | None = None) -> GroundTruth:
    result, labels = justify(case, sends, receipts, started=started, window=window,
                             monitor=monitor, observation_supplied=observation_supplied,
                             commitment_compatible=commitment_compatible)
    if error:
        status = "harness_error"
    elif (result, set(labels)) == (case.expected_result, set(case.expected_labels)):
        status = "completed"
    elif case.fault != "none":
        status = "failed_injection"  # recorded as it happened, never scored as the intended fault
    else:
        status = "deviated"
    exposed = tuple(sorted({pid for r in receipts for pid in r.protected_ids}))
    return GroundTruth(batch_id=batch_id, run_id=run_id, workload=workload, case_id=case.case_id,
                       attempt_number=attempt_number, intended_fault=case.fault,
                       started_monotonic=started, window_seconds=window, sends=tuple(sends),
                       receipts=tuple(receipts), monitor=monitor,
                       commitment_compatible=commitment_compatible,
                       observation_supplied=observation_supplied, error=error, status=status,
                       justified_result=result, justified_labels=labels, exposed_protected_ids=exposed)


class TruthStore:
    """Write-once ground-truth files for one run inside a batch's restricted folder."""

    def __init__(self, restricted: Path, run_id: str):
        if restricted.name != "restricted":
            raise ValueError("GROUND_TRUTH_MUST_BE_RESTRICTED")
        self.restricted = restricted
        self.root = restricted / "ground-truth" / run_id

    def write(self, truth: GroundTruth) -> Path:
        path = self.root / truth.case_id / f"{truth.attempt_number:02d}-{truth.attempt_id}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x", encoding="utf-8") as stream:  # never overwrite an earlier attempt
            stream.write(truth.model_dump_json(indent=2))
        return path

    def read(self) -> list[GroundTruth]:
        return [GroundTruth.model_validate_json(p.read_text(encoding="utf-8"))
                for p in sorted(self.root.glob("*/*.json"))]

    def attempts(self, case_id: str) -> int:
        """Earlier attempts of a case across every run of the batch, for attempt numbering."""
        return len(list((self.restricted / "ground-truth").glob(f"*/{case_id}/*.json")))
