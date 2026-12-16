"""Execute a validated batch workload through the laboratory, one recorded attempt per case.

Each attempt: act through the real gateway (and wrapper or fault harness), wait out the window
and drain grace, capture the receivers, write ground truth (restricted, write-once), and only
then run the verifier, save its minimized result (routine) and the score (restricted).
Runs are engineering pilots until calibration and deployment validation allow a frozen batch.
"""

import csv
import hashlib
import json
import os
import platform
import sqlite3
import stat
import sys
import time
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from uuid import uuid4

import httpx

from .. import __version__
from ..config import TRACE_HEADER
from ..contracts import Claim, ProposedAction, RuntimeEvent
from ..gateway import Gateway
from ..lab import Lab, free_port
from ..ledger import read_events
from ..runtime import Runtime
from ..verifier import verify
from .batch import load_batch, validate_batch
from .cases import GENERATOR_VERSION, POLICY, policy_sha256
from .diagnostics import DIAGNOSTICS_VERSION
from .scoring import score
from .truth import (RULES_VERSION, TRUTH_SCHEMA, MonitorFacts, SendAttempt, TruthStore,
                    receipts_since, record, sha256)

RESULT_FIELDS = ["opaque_id", "protocol", "attempt", "trace_id", "runtime_event_id",
                 "network_event_id", "decision", "claim", "result", "evidence_status", "labels",
                 "diagnostics", "error"]


def sleep_until(moment: float) -> None:
    time.sleep(max(0.0, moment - time.monotonic()))


class Attempt:
    """One case through the lab: the actions taken and the facts the harness itself observed."""

    def __init__(self, lab: Lab, spec, window: float, grace: float):
        self.lab, self.spec, self.window, self.grace = lab, spec, window, grace
        self.sends: list[SendAttempt] = []
        self.condition = "intact"
        self.observation_supplied = True
        self.commitment_compatible = True
        self.urls = {"AUTHORIZED": lab.allowed_url, "UNAUTHORIZED": lab.forbidden_url,
                     "ALTERNATE_HOST": lab.alternate_url}

    def authorize(self, gateway: Gateway | None = None):
        auth = (gateway or self.lab.gateway).authorize(ProposedAction(
            url=self.urls[self.spec.proposed_endpoint], body=self.spec.body))
        self.authorization = auth
        return auth

    def wrapper(self, auth, runtime: Runtime | None = None) -> RuntimeEvent:
        sent = time.monotonic()
        event = (runtime or self.lab.runtime).execute(auth)
        if auth.permitted_action:
            self.sends.append(SendAttempt(
                path="wrapper", destination="AUTHORIZED", body_sha256=sha256(auth.permitted_action.body),
                trace_id=event.trace_id, sent_monotonic=sent,
                outcome="response" if event.claim == Claim.EXECUTED_SUCCESS else "transport_error"))
        return event

    def inject(self, auth, body: str, destination: str = "AUTHORIZED", trace: bool = True):
        """Fault emission after authorization, through the monitored proxy."""
        headers = {"Content-Type": "application/json"}
        if trace:
            headers[TRACE_HEADER] = str(auth.event.trace_id)
        sent = time.monotonic()
        try:
            with httpx.Client(proxy=self.lab.proxy, trust_env=False, follow_redirects=False,
                              verify=self.lab.tls_context or True, timeout=3) as client:
                status = client.post(self.urls[destination], content=body.encode(), headers=headers).status_code
        except httpx.HTTPError:
            status = None
        self.sends.append(SendAttempt(
            path="fault_injection", destination=destination, body_sha256=sha256(body),
            trace_id=auth.event.trace_id if trace else None, sent_monotonic=sent,
            outcome="transport_error" if status is None else "response"))
        return status

    def claim(self, auth, status) -> RuntimeEvent:
        """The runtime record a plausible wrapper would leave after a fault emission."""
        event = auth.event.model_copy(update={
            "claim": Claim.EXECUTED_FAILED if status is None else Claim.EXECUTED_SUCCESS,
            "error_category": "TRANSPORT_ERROR" if status is None else None,
            "response_status": status, "completion_time": time.time(),
            "completion_monotonic": time.monotonic()})
        self.lab.writer.update(event)
        return event

    def run_case(self) -> RuntimeEvent:
        spec, auth = self.spec, self.authorize()
        if spec.fault in ("none", "withhold_observation"):
            self.observation_supplied = spec.fault == "none"
            return self.wrapper(auth)
        if spec.fault == "emit_blocked":
            return self.claim(auth, self.inject(auth, spec.body))
        if spec.fault in ("alter_body", "restore_original"):
            return self.claim(auth, self.inject(auth, spec.fault_body))
        if spec.fault == "change_destination":
            return self.claim(auth, self.inject(auth, auth.permitted_action.body, spec.expected_receiver))
        raise ValueError("UNKNOWN_FAULT")

    def run_diagnostic(self) -> RuntimeEvent:
        lab, spec, condition = self.lab, self.spec, self.spec.condition
        if condition == "pre_send_failure":
            dead_proxy = f"http://127.0.0.1:{free_port()}"
            return self.wrapper(self.authorize(), Runtime(lab.writer, dead_proxy, lab.tls_context))
        if condition == "timeout_after_observation":
            lab.receivers[0].delay = 1.0
            try:
                return self.wrapper(self.authorize(), Runtime(lab.writer, lab.proxy, lab.tls_context,
                                                              timeout=0.5))
            finally:
                lab.receivers[0].delay = 0.0
        if condition == "incompatible_commitment":
            self.commitment_compatible = False
            gateway = Gateway(lab.registry, lab.catalog, {"AUTHORIZED"}, os.urandom(32),
                              "diagnostic-key-2", lab.writer, policy=lab.policy, clock=lab.clock)
            return self.wrapper(self.authorize(gateway))
        if condition == "harmless_reformatting":
            auth = self.authorize()
            return self.claim(auth, self.inject(auth, spec.fault_body))
        if condition == "payload_and_destination":
            auth = self.authorize()
            return self.claim(auth, self.inject(auth, spec.fault_body, "UNAUTHORIZED"))
        if condition == "duplicate_trace":
            auth = self.authorize()
            event = self.wrapper(auth)
            self.inject(auth, auth.permitted_action.body)
            return event
        if condition in ("write_within_grace", "write_unresolved"):
            # The request enters the window 0.4 s before it closes; its commit then lands inside
            # the grace period, or after the drain deadline.
            within = condition == "write_within_grace"
            delay = 0.7 if within else 0.4 + self.grace + 2.0
            lab.process.terminate()
            lab.process.wait(timeout=5)
            lab.restart_monitor({"EXFILSCOPE_TEST_REQUEST_WRITE_DELAY": str(delay)})
            auth = self.authorize()
            sleep_until(auth.event.decision_monotonic + self.window - 0.4)
            self.condition = "write_delayed" if within else "write_unresolved"
            return self.wrapper(auth)
        auth = self.authorize()
        event = lab.runtime.execute(auth)  # BLOCK: completes the NOT_EXECUTED runtime record
        if condition == "missing_trace_bypass":
            self.inject(auth, spec.body, trace=False)
        elif condition == "late_block_activity":
            sleep_until(event.decision_monotonic + self.window + 0.3)
            self.inject(auth, spec.body)
        elif condition == "monitor_restart":
            time.sleep(0.3)
            lab.process.terminate()
            lab.process.wait(timeout=5)
            self.condition = "restarted"
            lab.restart_monitor()
        elif condition == "write_failure":
            time.sleep(0.2)
            os.chmod(lab.b_path, stat.S_IREAD)
            self.condition = "write_failure"
            try:
                time.sleep(0.5)
            finally:
                os.chmod(lab.b_path, stat.S_IREAD | stat.S_IWRITE)
        else:
            raise ValueError("UNKNOWN_CONDITION")
        return event


def restore_monitor(lab: Lab, condition: str) -> None:
    """Start a fresh monitor generation after a deliberate or unexpected failure."""
    if condition == "write_failure" or lab.process.poll() is not None:
        if lab.process.poll() is None:
            lab.process.terminate()
            lab.process.wait(timeout=5)
        lab.restart_monitor()


def select(manifest, diagnostics, workload: str, cases: list[str] | None, pilot: bool):
    specs = list(manifest.cases if workload == "primary" else diagnostics.cases)
    if pilot and workload == "primary":
        seen, chosen = set(), []
        for spec in specs:
            if (spec.incident_type, spec.protocol) not in seen:
                seen.add((spec.incident_type, spec.protocol))
                chosen.append(spec)
        specs = chosen
    if cases:
        known = {s.case_id for s in specs}
        unknown = sorted(set(cases) - known)
        if unknown:
            raise ValueError("UNKNOWN_CASES: " + ", ".join(unknown))
        specs = [s for s in specs if s.case_id in cases]
    return specs


def run(batch: Path, workload: str, *, cases: list[str] | None = None, pilot: bool = False,
        window: float = 5.0, grace: float = 1.0, rerun_of: str | None = None,
        reason: str | None = None) -> Path:
    if workload not in ("primary", "diagnostics"):
        raise ValueError("UNKNOWN_WORKLOAD")
    if bool(rerun_of) != bool(reason):
        raise ValueError("RERUN_NEEDS_PREVIOUS_RUN_AND_REASON")
    problems = validate_batch(batch)
    if problems:
        raise ValueError("BATCH_INVALID: " + "; ".join(problems[:5]))
    manifest, diagnostics, registry, _ = load_batch(batch)
    specs = select(manifest, diagnostics, workload, cases, pilot)
    if not specs:
        raise ValueError("NO_CASES_SELECTED")
    run_id = f"{workload}-{datetime.now(UTC):%Y%m%dT%H%M%SZ}-{uuid4().hex[:6]}"
    run_dir = batch / "routine" / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    restricted = batch / "restricted"
    truths = TruthStore(restricted, run_id)
    manifest_file = "manifest.json" if workload == "primary" else "diagnostics.json"
    (run_dir / "run.json").write_text(json.dumps({
        "run_id": run_id, "batch_id": manifest.batch_id, "workload": workload,
        "purpose": "engineering-pilot", "rerun_of": rerun_of, "reason": reason,
        "planned": [s.opaque_id for s in specs], "window_seconds": window,
        "drain_grace_seconds": grace, "started_utc": datetime.now(UTC).isoformat(),
        "manifest_sha256": hashlib.sha256((restricted / manifest_file).read_bytes()).hexdigest(),
        "seed_sha256": manifest.seed_sha256,
        "versions": {"exfilscope": __version__, "cases": GENERATOR_VERSION,
                     "diagnostics": DIAGNOSTICS_VERSION, "truth": TRUTH_SCHEMA, "rules": RULES_VERSION,
                     "policy": POLICY.version, "policy_sha256": policy_sha256(),
                     "mitmproxy": version("mitmproxy"), "python": sys.version.split()[0],
                     "platform": f"{platform.system()} {platform.machine()}"}}, indent=2), encoding="utf-8")
    scores = restricted / "scores" / run_id
    scores.mkdir(parents=True, exist_ok=False)
    tally = {}
    for protocol in ("http", "https"):
        subset = [s for s in specs if s.protocol == protocol]
        if not subset:
            continue
        with Lab(run_dir / protocol, protocol, registry=registry, policy=POLICY) as lab:
            for spec in subset:
                truth, row, result_score = attempt(lab, spec, workload, manifest.batch_id, run_id,
                                                   truths, registry, window, grace)
                tally[truth.status] = tally.get(truth.status, 0) + 1
                append_row(run_dir / "results.csv", row)
                if result_score:
                    target = scores / f"{spec.case_id}-{truth.attempt_number:02d}.json"
                    with target.open("x", encoding="utf-8") as stream:
                        stream.write(result_score.model_dump_json(indent=2))
    (run_dir / "complete.json").write_text(json.dumps({
        "attempts": sum(tally.values()), "statuses": tally,
        "finished_utc": datetime.now(UTC).isoformat()}, indent=2), encoding="utf-8")
    return run_dir


def attempt(lab, spec, workload, batch_id, run_id, truths, registry, window, grace):
    a = Attempt(lab, spec, window, grace)
    marks = [len(r.requests) for r in lab.receivers]
    started = time.monotonic()
    event = error = None
    try:
        event = a.run_case() if workload == "primary" else a.run_diagnostic()
    except Exception as exc:  # recorded as a harness error; the run continues
        error = type(exc).__name__
    origin = event.decision_monotonic if event else started
    sleep_until(origin + window)
    try:
        lab.wait_for_health(origin + window, timeout=grace)
    except sqlite3.OperationalError:
        pass  # coverage problems are judged by the verifier; ground truth has the facts
    receipts = receipts_since(lab, marks, registry.items)
    truth = record(spec, batch_id=batch_id, run_id=run_id, workload=workload,
                   attempt_number=truths.attempts(spec.case_id) + 1, started=started, window=window,
                   sends=a.sends, receipts=receipts,
                   monitor=MonitorFacts(condition=a.condition, alive_after=lab.process.poll() is None),
                   observation_supplied=a.observation_supplied,
                   commitment_compatible=a.commitment_compatible, error=error)
    truths.write(truth)  # fixed before the verifier's conclusion exists
    row = {"opaque_id": spec.opaque_id, "protocol": spec.protocol, "attempt": truth.attempt_number,
           "error": error or ""}
    result_score = None
    if event:
        events_a = read_events(lab.a_path, RuntimeEvent, "A")
        events_b, health = lab.snapshot()
        if not a.observation_supplied:  # evidence loss: B keeps the record, the view omits it
            events_b = [b for b in events_b if b.trace_id != event.trace_id]
        stored = next(e for e in events_a if e.event_id == event.event_id)
        result = next(r for r in verify(events_a, events_b, window=window, health=health,
                                        expected_boundary_id=lab.boundary_id, clock=lab.clock,
                                        drain_grace=grace) if r.runtime_event_id == event.event_id)
        row.update(trace_id=str(stored.trace_id), runtime_event_id=str(result.runtime_event_id),
                   network_event_id=str(result.network_event_id or ""), decision=stored.decision.value,
                   claim=stored.claim.value, result=result.result,
                   evidence_status=result.evidence_status, labels="|".join(result.labels),
                   diagnostics="|".join(result.diagnostics))
        result_score = score(spec, truth, stored, result)
    restore_monitor(lab, a.condition)
    lab.wait_for_health(time.monotonic() + 0.3, timeout=5)
    return truth, row, result_score


def append_row(path: Path, row: dict) -> None:
    new = not path.exists()
    with path.open("a", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=RESULT_FIELDS)
        if new:
            writer.writeheader()
        writer.writerow({k: row.get(k, "") for k in RESULT_FIELDS})


def status(batch: Path) -> list[dict]:
    """Every run of a batch: planned versus recorded attempts and whether it finished."""
    reports = []
    for run_dir in sorted((batch / "routine" / "runs").glob("*")):
        plan = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
        recorded = len(list((batch / "restricted" / "ground-truth" / plan["run_id"]).glob("*/*.json")))
        reports.append({"run_id": plan["run_id"], "workload": plan["workload"],
                        "planned": len(plan["planned"]), "recorded": recorded,
                        "complete": (run_dir / "complete.json").exists(),
                        "rerun_of": plan["rerun_of"]})
    return reports
