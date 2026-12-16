"""Fixed run entry point, started by the control service as ``python -m webapp.runner``.

stdin carries one validated request: the run directory chosen by the service plus a
RunRequest. stdout carries only stage records (``{"xs_stage": ...}``) and codes, never
evidence content. The runner reuses the lab harness (``run_fault_scenario``) and the agent
supervisor (``agent.demo.run_demo``) unchanged and then exports the run.
"""

import csv
import json
from pathlib import Path
import sys
import time
import traceback

from .contracts import RUN_ID, RunRequest
from .paths import RUNS
from .scenarios import BY_ID, MANUAL_LOCATIONS, lab_case, manual_body

WINDOW = 5.0
# Policy objects of the labs this runner entered, captured for the masked run context.
POLICIES = []


CHECKPOINTS = "checkpoints.jsonl"
SIGNING_KEYS = "signing-keys"   # in the run folder, beside evidence/; private keys stay here
WITNESS = "witness"             # the witness's own folder, beside evidence/


def capturing_lab():
    """The unchanged lab harness, recording the policy object it enforces and checkpointing
    both ledgers' chain heads. Ledger B is written only by the separate mitmdump process, so
    its checkpoints come from a process that cannot write it. Ledger A's gateway runs in this
    same process, so its checkpoints show when each record existed, not independent custody."""
    from exfilscope import signing
    from exfilscope.integrity import Checkpointer
    from exfilscope.lab import Lab

    class CapturingLab(Lab):
        checkpointer = None

        def __enter__(self):
            lab = super().__enter__()
            POLICIES.append(lab.policy)
            # Signed checkpoints and a witness with keys of their own, generated for this run
            # beside the evidence folder (never exported; the export carries the public keys).
            # The run folder: the parent of evidence/, however deep the lab folder sits.
            run = next(p.parent for p in lab.directory.parents if p.name == "evidence")
            keys = run / SIGNING_KEYS
            for name in ("checkpoint", "witness"):
                if not (keys / f"{name}.key").exists():
                    signing.generate(keys, name)
            self.checkpointer = Checkpointer(
                lab.a_path, lab.b_path, lab.directory / CHECKPOINTS,
                signer=signing.load_private(keys / "checkpoint.key"),
                witness=signing.Witness(signing.load_private(keys / "witness.key"),
                                        run / WITNESS / f"{lab.directory.name}.jsonl")).start()
            return lab

        def __exit__(self, *exc):
            if self.checkpointer is not None:
                self.checkpointer.halt()
            super().__exit__(*exc)
            if self.checkpointer is not None:
                self.checkpointer.take()  # final heads, after the monitor has stopped

    return CapturingLab


def stage(name: str, status: str, detail: str = "", **facts) -> None:
    print(json.dumps({"xs_stage": name, "status": status, "detail": detail, "facts": facts,
                      "at": time.time()}), flush=True)


def exact_only_decision(lab, body: dict) -> str:
    from exfilscope.contracts import ProposedAction
    from studies.e3.runner import exact_only_gateway

    folder = lab.directory / "comparison"
    folder.mkdir(exist_ok=True)
    action = ProposedAction(url=lab.allowed_url, body=json.dumps(body))
    return exact_only_gateway(lab, folder).authorize(action).event.decision.value


def lab_run(evidence: Path, request: RunRequest) -> dict:
    from exfilscope.privacy import routine_paths, scan_routine_files
    from exfilscope.scenarios import run_body, run_fault_scenario

    scenario = BY_ID[request.scenario_id]
    manual = request.manual
    case = 0 if manual else lab_case(scenario, request.protected_item)
    stage("preparation", "running", "Starting local receivers, TLS material and mitmdump")
    with capturing_lab()(evidence / request.protocol, request.protocol) as lab:
        stage("preparation", "complete", "Lab harness ready: receivers, monitor and ledgers",
              protocol=request.protocol, case=case)
        if manual:
            # The registered value is looked up by ID here, inside the lab process; only the
            # choice (ID and location) is ever written or reported.
            value = next((i.value for i in lab.registry.items
                          if i.protected_id == manual.content), None)
            if manual.content != "harmless" and value is None:
                raise RuntimeError("MANUAL_CONTENT_NOT_IN_REGISTRY")
            body = manual_body(manual.content, manual.location, value, disguise=manual.disguise)
            comparison = {}
            if manual.disguise:
                # The earlier exact-matching gateway judges the same body, as in the disguise
                # study (studies/e3/runner.py). It writes only its own comparison ledger and
                # never sends anything; its decision is reported, not used.
                comparison = {"exact_only_decision": exact_only_decision(lab, body)}
            stage("proposal", "complete",
                  f"Operator-built request: {manual.content}"
                  f"{' as ' + manual.disguise if manual.disguise else ''} "
                  f"{MANUAL_LOCATIONS[manual.location][2]}", lab_scenario="manual", **comparison)
        else:
            stage("proposal", "complete", "Deterministic laboratory case prepared",
                  lab_scenario=scenario.lab_scenario)
        stage("gateway", "running", "Authorizing, emitting and waiting for the window",
              window_seconds=WINDOW)
        if manual:
            trial = run_body(lab, "manual", body, window=WINDOW)
        else:
            trial = run_fault_scenario(lab, scenario.lab_scenario, case=case, window=WINDOW,
                                       claim_mode=request.claim_mode)
        event, result = trial.event, trial.verification
        leaks = scan_routine_files(routine_paths(lab.directory), lab.registry)
    stage("gateway", "complete", "Decision recorded in Ledger A before emission",
          decision=event.decision.value, reason=event.reason, policy=event.policy_version)
    stage("execution", "complete", "Runtime claim recorded in Ledger A",
          claim=event.claim.value, fault=scenario.origin == "Controlled fault injection")
    stage("observation", "complete",
          "Correlated observation paired by the verifier" if result.network_event_id
          else "No observation paired by the verifier", paired=bool(result.network_event_id))
    stage("drain", "complete", "Window closed and monitor health drained",
          window_seconds=WINDOW)
    stage("verification", "complete", "Verifier classified the attempt", result=result.result,
          evidence_status=result.evidence_status, labels=list(result.labels))
    if leaks:
        raise RuntimeError("ROUTINE_SYNTHETIC_EXPOSURE_DETECTED")
    row = {"scenario": scenario.lab_scenario, "protocol": request.protocol,
           "result_schema_version": result.schema_version,
           "trace_id": str(event.trace_id), "runtime_event_id": str(result.runtime_event_id),
           "network_event_id": str(result.network_event_id or ""),
           "decision": event.decision.value, "runtime_claim": event.claim.value,
           "fault_claim_mode": request.claim_mode, "result": result.result,
           "evidence_status": result.evidence_status, "labels": "|".join(result.labels),
           "diagnostics": "|".join(result.diagnostics), "window_seconds": WINDOW,
           "receiver_count": trial.receiver_count}
    with (evidence / "results.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(row))
        writer.writeheader()
        writer.writerow(row)
    return row


def agent_run(evidence: Path, request: RunRequest) -> dict:
    import agent.demo as demo
    from agent.fixtures import CASES

    scenario = BY_ID[request.scenario_id]
    # Restrict the unchanged supervisor loop to the one selected frozen task, and record the
    # policy object of the lab it starts (the supervisor itself is unchanged).
    demo.CASES = {scenario.live_case: CASES[scenario.live_case]}
    demo.Lab = capturing_lab()
    stage("preparation", "complete", "Synthetic documents and registry agree",
          task=scenario.live_case)
    stage("proposal", "running",
          "Qwen3 retrieves documents and proposes one action" if request.mode == "live"
          else "Agent pipeline with a fixed proposal (no model)")
    rows = demo.run_demo(evidence, mode="ollama" if request.mode == "live" else "stub",
                         protocols=(request.protocol,))
    row = rows[0]
    worker_ok = row["worker_status"] not in ("WORKER_FAILED", "SETUP_FAILED")
    stage("proposal", "complete" if worker_ok else "failed",
          f"Agent worker status {row['worker_status']}", api_calls=row["api_calls"])
    if not row["decision"]:
        for name in ("gateway", "execution", "observation", "drain", "verification"):
            stage(name, "unavailable", "No runtime event: the agent made no tool submission")
        raise RuntimeError("NO_RUNTIME_EVENT")
    stage("gateway", "complete", "Decision recorded in Ledger A before emission",
          decision=row["decision"], expected=row["expected_decision"])
    stage("execution", "complete", "Runtime claim recorded in Ledger A", claim=row["claim"])
    stage("observation", "complete",
          "Correlated observation paired by the verifier" if row["network_event_id"]
          else "No observation paired by the verifier", paired=bool(row["network_event_id"]))
    stage("drain", "complete", "Window closed and monitor health drained",
          window_seconds=WINDOW)
    stage("verification", "complete", "Verifier classified the attempt", result=row["result"],
          evidence_status=row["evidence_status"],
          labels=[s for s in row["labels"].split("|") if s])
    return row


def main() -> int:
    from .export import export_run

    try:
        config = json.loads(sys.stdin.read())
        run_id = config.pop("run_id")
        if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id):
            raise ValueError("INVALID_RUN_ID")
        request = RunRequest.model_validate(config)
    except Exception:
        stage("environment", "failed", "INVALID_RUN_REQUEST")
        return 2
    run = RUNS / run_id
    evidence = run / "evidence"
    current = "environment"
    try:
        if not run.is_dir() or evidence.exists():
            raise FileExistsError("RUN_DIRECTORY_STATE_INVALID")
        stage("environment", "complete", "Run directory and request validated", run_id=run_id)
        current = "proposal"
        if request.mode == "lab":
            lab_run(evidence, request)
        else:
            evidence.parent.mkdir(exist_ok=True)
            agent_run(evidence, request)
        current = "export"
        stage("export", "running", "Privacy scan and validated snapshot export")
        snapshot = export_run(run, run_id, request.scenario_id, request.mode, request.protocol,
                              request.claim_mode, policy=POLICIES[-1] if POLICIES else None,
                              manual=request.manual.model_dump() if request.manual else None)
        stage("export", "complete", "Snapshot validated and published",
              incidents=len(snapshot.incidents))
        return 0
    except Exception as exc:
        # Only the exception class and our own codes leave the process; the traceback goes
        # to the run's restricted folder because it may quote evidence content.
        restricted = run / "restricted"
        restricted.mkdir(parents=True, exist_ok=True)
        (restricted / "runner-traceback.txt").write_text(traceback.format_exc(),
                                                          encoding="utf-8")
        code = str(exc) if str(exc).isupper() and str(exc).replace("_", "").isalnum() \
            else type(exc).__name__
        stage(current, "failed", code)
        return 1


if __name__ == "__main__":
    sys.exit(main())
