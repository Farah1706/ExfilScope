"""Calibration and paired latency measurement."""

import json
import math
import os
import platform
import statistics
import subprocess
import sys
import time
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from uuid import UUID, uuid4


from ..canonical import canonical_bytes
from ..clock import ClockContext
from ..config import TRACE_HEADER
from ..contracts import ProposedAction, RuntimeEvent, ObservedEvent
from ..health import assess_coverage
from ..lab import Lab
from ..ledger import read_events
from ..runtime import Runtime
from ..verifier import verify
from .files import inside_artifacts, write, digest

INSTRUMENT = "performance-3"
ARM_HEADER = "X-ExfilScope-Measurement"
SIZES = (1024, 8192, 65536)
FORMULAS = {"health_gap": "max(0.3, 2 * max_heartbeat_interval_seconds)",
            "G": "max(1, 2 * max_observation_to_commit_confirmation_seconds)",
            "W": "ceil(max(5, 2 + G + 2 * health_gap))"}


def body(size, field="text"):
    if size not in SIZES:
        raise ValueError("UNSUPPORTED_TIMING_BODY_SIZE")
    if field not in ("text", "note"):
        raise ValueError("UNSUPPORTED_TIMING_BODY_FIELD")
    result = canonical_bytes({field: "a" * (size - 11)}).decode()
    if len(result.encode()) != size:
        raise ValueError("BODY_SIZE_MISMATCH")
    return result


def plan(seed, kind, body_field="text"):
    if len(seed) != 32 or kind not in ("calibration", "latency"):
        raise ValueError("INVALID_MEASUREMENT_PLAN")
    strata = [(p, s) for p in ("http", "https") for s in SIZES]
    strata.sort(key=lambda x: digest(seed + f"{x[0]}-{x[1]}".encode()))
    result = {"instrument": INSTRUMENT, "kind": kind, "seed_sha256": digest(seed),
            "strata": [{"protocol": p, "bytes": s, "body_sha256": digest(body(s, body_field).encode())}
                       for p, s in strata] if kind == "latency" else
                      [{"protocol": p, "bytes": 65536, "requests": 20} for p in ("http", "https")],
            "warmups_per_arm": 10 if kind == "latency" else 0,
            "pairs_per_stratum": 30 if kind == "latency" else 0,
            "total_measured_requests": 360 if kind == "latency" else 40,
            "total_warmups": 120 if kind == "latency" else 0,
            "timeout_seconds": 2.0, "heartbeat_seconds": 0.1,
            "timer": "perf_counter_ns: pre-gateway entry through wrapper completion",
            "quartiles": "inclusive linear interpolation (type 7); IQR unavailable for n < 2"}
    if body_field != "text":
        result.update(instrument="container-performance-1", body_field=body_field)
    return result


def bounds(delays, intervals):
    if not delays or not intervals or any(not math.isfinite(x) or x < 0 for x in delays) \
            or any(not math.isfinite(x) or x <= 0 for x in intervals):
        raise ValueError("INVALID_CALIBRATION_TIMING")
    gap, grace = max(0.3, 2 * max(intervals)), max(1.0, 2 * max(delays))
    return {"health_gap": gap, "G": grace, "W": math.ceil(max(5, 2 + grace + 2 * gap))}


def latency_summary(differences):
    if any(not math.isfinite(x) for x in differences):
        raise ValueError("NONFINITE_LATENCY")
    q = statistics.quantiles(differences, n=4, method="inclusive") if len(differences) > 1 else None
    return {"valid_pairs": len(differences),
            "median_difference_ms": statistics.median(differences) if differences else None,
            "q1_ms": q[0] if q else None, "q3_ms": q[2] if q else None,
            "iqr_ms": q[2] - q[0] if q else None}


def append(path, row):
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(row, sort_keys=True, allow_nan=False) + "\n")
        stream.flush()


def rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def source_version():
    root = Path(__file__).resolve().parents[3]
    result = subprocess.run(["git", "-c", f"safe.directory={root.as_posix()}", "rev-parse", "HEAD"],
                            cwd=root, capture_output=True, text=True)
    state = subprocess.run(["git", "-c", f"safe.directory={root.as_posix()}", "status", "--porcelain"],
                           cwd=root, capture_output=True, text=True)
    sources = {p.relative_to(root).as_posix(): digest(p.read_bytes())
               for p in sorted((root / "src").rglob("*.py"))}
    return {"revision": result.stdout.strip() if result.returncode == 0 else "unavailable",
            "working_tree_dirty": bool(state.stdout.strip()) if state.returncode == 0 else None,
            "source_sha256": digest(json.dumps(sources, sort_keys=True).encode()),
            "python": sys.version.split()[0], "platform": platform.platform(),
            "machine": platform.machine(), "processor": platform.processor(),
            "httpx": version("httpx"), "mitmproxy": version("mitmproxy"),
            "logical_cpus": os.cpu_count(),
            "load_average": list(os.getloadavg()) if hasattr(os, "getloadavg") else None,
            "timer_resolution_seconds": time.get_clock_info("perf_counter").resolution,
            "load_control": "No automatic CPU-load suppression; ambient load remains a limitation"}


def prepare(output, seed, kind, *, rerun_of=None, reason=None, body_field="text"):
    if bool(rerun_of) != bool(reason) or (reason is not None and (not reason.strip() or len(reason) > 512)):
        raise ValueError("RERUN_REQUIRES_PREDECESSOR_AND_REASON")
    predecessor = None
    if rerun_of is not None:
        raw = (rerun_of / "run.json").read_bytes()
        previous = json.loads(raw)
        if previous["plan"]["kind"] != kind:
            raise ValueError("RERUN_WORKLOAD_KIND_MISMATCH")
        predecessor = {"run_id": str(UUID(previous["run_id"])),
                       "run_manifest_sha256": digest(raw), "reason": reason}
    output = inside_artifacts(output)
    output.mkdir(parents=True, exist_ok=False)
    write(output / "plan.json", plan(seed, kind, body_field))
    write(output / "restricted/seed.json", {"seed": seed.hex()})
    if predecessor is not None:
        write(output / "restricted/predecessor.json", predecessor)
    return output


def load_plan(root):
    actual = json.loads((root / "plan.json").read_bytes())
    if actual.get("instrument") not in (INSTRUMENT, "container-performance-1"):
        raise ValueError("UNSUPPORTED_MEASUREMENT_VERSION")
    seed = bytes.fromhex(json.loads((root / "restricted/seed.json").read_bytes())["seed"])
    if actual != plan(seed, actual["kind"], actual.get("body_field", "text")):
        raise ValueError("PLAN_NOT_REPRODUCIBLE")
    return actual


def timed_send(lab, runtime, action, arm, sample_id, phase, path):
    """No window wait, pool creation, setup, or model work enters this interval."""
    row = {"sample_id": sample_id, "arm": arm, "phase": phase,
           "input_sha256": digest(action.body.encode()), "bytes": len(action.body.encode()),
           "host_id": lab.clock.host_id, "clock_domain_id": lab.clock.clock_domain_id}
    event = None
    stopped = None
    start = time.perf_counter_ns()
    row["entry_monotonic"] = time.monotonic()
    try:
        if arm == "E":
            auth = lab.gateway.authorize(action)
            row["send_monotonic"] = time.monotonic()
            event = runtime.execute(auth)
            stopped = time.perf_counter_ns()
            row["completion_monotonic"] = time.monotonic()
            row.update(trace_id=str(event.trace_id), event_id=str(event.event_id),
                       decision=event.decision.value, claim=event.claim.value,
                       status=event.response_status, decision_monotonic=event.decision_monotonic)
            row["error"] = event.error_category
        else:
            trace = str(uuid4())
            row.update(trace_id=trace, send_monotonic=time.monotonic())
            response = runtime.client.request(action.method, action.url, content=action.body.encode(),
                          headers={"Content-Type": "application/json", TRACE_HEADER: trace})
            stopped = time.perf_counter_ns()
            row["completion_monotonic"] = time.monotonic()
            row.update(status=response.status_code, error=None)
    except BaseException as exc:
        stopped = time.perf_counter_ns()
        row["completion_monotonic"] = time.monotonic()
        row["error"] = type(exc).__name__
        if not isinstance(exc, Exception):
            raise
    finally:
        row["elapsed_ns"] = (stopped if stopped is not None else time.perf_counter_ns()) - start
        append(path, row)
    return row, event


def cohort_snapshot(lab, directory, start, end, parameters):
    waiting = time.perf_counter_ns()
    lab.wait_for_health(end, timeout=parameters["G"])
    bs, hs = lab.snapshot()
    write(directory / "cohort.json", {"start": start, "end": end, "now": time.monotonic(),
          "wait_ns": time.perf_counter_ns() - waiting, "parameters": parameters,
          "clock": lab.clock.model_dump(mode="json"), "boundary": lab.boundary_id,
          "network": [b.model_dump(mode="json") for b in bs],
          "health": [h.model_dump(mode="json") for h in hs]})


def transport_evidence(directory):
    from ..health import CollectionHealth
    c = json.loads((directory / "cohort.json").read_bytes())
    journal = rows(directory / "measurement.jsonl")
    requests = [r for r in journal if r["kind"] == "request"]
    connections = [r for r in journal if r["kind"] == "connection"]
    for r in requests:
        corresponding = [v["upstream"] for v in connections
                         if v["trace_id"] == r["transport"]["trace_id"]]
        r["upstream"] = corresponding[0] if len(corresponding) == 1 else None
    bs = [ObservedEvent.model_validate_json(json.dumps(b)) for b in c["network"]]
    observed = {str(b.event_id): b for b in bs}
    for r in requests:
        if r["arm"] == "B":
            event = ObservedEvent.model_validate_json(json.dumps(r["transport"]))
            if str(event.event_id) in observed:
                raise ValueError("BASELINE_EVENT_IN_LEDGER_B")
            observed[str(event.event_id)] = event
    hs = [CollectionHealth.model_validate_json(json.dumps(h)) for h in c["health"]]
    p = c["parameters"]
    faults = list(assess_coverage(hs, list(observed.values()), start=c["start"], end=c["end"],
          now=c["now"], boundary_id=c["boundary"], key_id="lab-key-1", max_gap=p["health_gap"],
          host_id=c["clock"]["host_id"], clock_domain_id=c["clock"]["clock_domain_id"], drain_grace=p["G"]))
    actual_b = read_events(directory / "lab/ledger_b/network.sqlite", ObservedEvent, "B")
    # Response-status updates do not alter request evidence. Snapshot requests must
    # still exist in the original ledger, not merely in a derived JSON file.
    from ..health import request_fingerprint
    if {request_fingerprint(b) for b in bs} != {request_fingerprint(b) for b in actual_b}:
        faults.append("NETWORK_SNAPSHOT_DISAGREES_WITH_LEDGER")
    if len({h.run_id for h in hs}) != 1:
        faults.append("MONITOR_RESTART")
    # Every snapshot health record has one post-commit instrument entry. A file that
    # ends during an append, or misses records, cannot establish complete instrumentation.
    writes = [r for r in journal if r["kind"] != "connection"]
    committed = {(r["run_id"], r["sequence"]): r for r in writes}
    if len(committed) != len(writes):
        faults.append("DUPLICATE_COMMIT_INSTRUMENTATION")
    if any((str(h.run_id), h.sequence) not in committed for h in hs):
        faults.append("MISSING_COMMIT_INSTRUMENTATION")
    for h in hs:
        r = committed.get((str(h.run_id), h.sequence))
        if r is not None:
            prepared = r["observed"] if r["kind"] == "request" else r["prepared"]
            if not (math.isfinite(r["committed"]) and prepared <= r["committed"]):
                faults.append("INVALID_COMMIT_CONFIRMATION")
    return c, requests, hs, faults


def enabled_faults(sample, directory, c):
    if sample["arm"] != "E":
        return []
    a = [e for e in read_events(directory / "lab/ledger_a/runtime.sqlite", RuntimeEvent, "A")
         if str(e.trace_id) == sample.get("trace_id")]
    b = [e for e in c["network"] if e["trace_id"] == sample.get("trace_id")]
    if len(a) != 1 or len(b) != 1:
        return ["MISSING_OR_AMBIGUOUS_ENABLED_EVIDENCE"]
    e, observed = a[0], b[0]
    if (str(e.event_id) != sample.get("event_id") or e.permitted is None or
            e.permitted.model_dump(mode="json") != observed["observed"] or not e.payload_hmac or
            e.payload_hmac != observed["payload_hmac"] or e.key_id != observed["key_id"] or
            e.canonicalization_version != observed["canonicalization_version"]):
        return ["ENABLED_EVIDENCE_DIVERGENCE"]
    return []


def sample_faults(sample, matches, c):
    faults = []
    if sample.get("error") or sample.get("status") != 200:
        faults.append("EXECUTION_FAILED")
    if type(sample.get("elapsed_ns")) is not int or sample["elapsed_ns"] <= 0:
        faults.append("INVALID_DURATION")
    if len(matches) != 1:
        return faults + ["MISSING_OR_AMBIGUOUS_OBSERVATION"]
    r = matches[0]
    t = r["transport"]
    if (t["host_id"], t["clock_domain_id"]) != (sample["host_id"], sample["clock_domain_id"]):
        faults.append("INCOMPATIBLE_CLOCK_DOMAIN")
    if (sample["host_id"], sample["clock_domain_id"]) != (
            c["clock"]["host_id"], c["clock"]["clock_domain_id"]):
        faults.append("INCOMPATIBLE_CLOCK_DOMAIN")
    if not (sample["entry_monotonic"] <= sample["send_monotonic"] <= r["observed"] <= r["commit_started"] <= r["committed"]
            <= c["now"]):
        faults.append("INVALID_MONOTONIC_ORDER")
    if r["observed"] > sample["completion_monotonic"]:
        faults.append("OBSERVATION_AFTER_COMPLETION")
    if t["request_size"] != sample["bytes"] or r["arm"] != sample["arm"] or t["anomalies"]:
        faults.append("INCOMPATIBLE_OBSERVATION")
    if sample["arm"] == "E" and (sample.get("decision"), sample.get("claim")) != (
            "ALLOW", "EXECUTED_SUCCESS"):
        faults.append("NOT_MATCHING_ALLOW")
    return faults


def analyze_calibration(root):
    manifest = json.loads((root / "run.json").read_bytes())
    delays, intervals, attempts, failures = [], [], [], []
    for directory in sorted(root.glob("cal-*/")):
        c, requests, hs, common = transport_evidence(directory)
        verification = {r["sample_id"]: r["faults"] for r in rows(directory / "verification.jsonl")}
        pulses = [h.monotonic_time for h in hs if h.kind == "PULSE"]
        intervals.extend(b - a for a, b in zip(pulses, pulses[1:]))
        samples = rows(directory / "samples.jsonl")
        if len(samples) != manifest["planned_requests"] // 2 or len(requests) != len(samples):
            common.append("INCOMPLETE_PROTOCOL_ALLOCATION")
        if len({s["sample_id"] for s in samples}) != len(samples):
            common.append("DUPLICATE_SAMPLE_ID")
        for s in samples:
            matching = [r for r in requests if r["transport"]["trace_id"] == s.get("trace_id")]
            faults = common + sample_faults(s, matching, c) + enabled_faults(s, directory, c)
            if s["bytes"] != 65536 or s["input_sha256"] != digest(body(65536, manifest.get("plan", {}).get("body_field", "text")).encode()):
                faults.append("INCORRECT_CALIBRATION_BODY")
            if len(matching) == 1:
                delay = matching[0]["committed"] - matching[0]["observed"]
                if math.isfinite(delay) and delay >= 0:
                    delays.append(delay)
            faults += verification.get(s["sample_id"], ["MISSING_VERIFICATION_CHECK"])
            attempts.append({"sample_id": s["sample_id"], "faults": sorted(set(faults))})
            if faults:
                failures.append(s["sample_id"])
    candidate = bounds(delays, intervals) if delays and intervals else None
    # Recheck the *derived* bounds against retained coverage, rather than assuming
    # that a provisional five-second check also supports a larger computed window.
    if candidate is not None:
        for directory in sorted(root.glob("cal-*/")):
            c, _, hs, _ = transport_evidence(directory)
            bs = [ObservedEvent.model_validate_json(json.dumps(b)) for b in c["network"]]
            actual = verify(read_events(directory / "lab/ledger_a/runtime.sqlite", RuntimeEvent, "A"), bs,
                window=candidate["W"], health=hs, now=c["now"], expected_boundary_id=c["boundary"],
                clock=ClockContext.model_validate(c["clock"]), max_health_gap=candidate["health_gap"],
                drain_grace=candidate["G"])
            if any(r.result != "MATCH" for r in actual):
                failures.append("DERIVED_BOUNDS_NOT_SUPPORTED_BY_RETAINED_COVERAGE")
    full = manifest["mode"] == "calibration" and len(attempts) == 40 and not failures
    if len(attempts) != manifest["planned_requests"]:
        failures.append("INCOMPLETE_ALLOCATION")
        full = False
    return {"kind": "calibration", "status": "CALIBRATION_VALIDATED_UNFROZEN" if full else
            "ENGINEERING_CANDIDATE" if not failures else "INVALID_CALIBRATION",
            "parameters": candidate, "formulas": FORMULAS, "attempts": attempts,
            "failures": failures, "commit_delay_seconds": delays,
            "heartbeat_intervals_seconds": intervals, "frozen": False}


def analyze_latency(root):
    manifest = json.loads((root / "run.json").read_bytes())
    strata = []
    for directory in sorted(root.glob("lat-*/")):
        c, requests, hs, common = transport_evidence(directory)
        samples = rows(directory / "samples.jsonl")
        latest_origin = max((s.get("decision_monotonic", s["entry_monotonic"]) for s in samples), default=c["start"])
        if c["end"] < latest_origin + c["parameters"]["W"]:
            common.append("INCOMPLETE_OBSERVATION_HORIZON")
        validated = {}
        for s in samples:
            matches = [r for r in requests if r["transport"]["trace_id"] == s.get("trace_id")]
            faults = common + sample_faults(s, matches, c) + enabled_faults(s, directory, c)
            if len(matches) == 1 and not matches[0]["upstream"]:
                faults.append("UPSTREAM_CONNECTION_UNPROVEN")
            size = int(directory.name.rsplit("-", 1)[1])
            if s["bytes"] != size or s["input_sha256"] != digest(body(size, manifest["plan"].get("body_field", "text")).encode()):
                faults.append("INCORRECT_STRATUM_BODY")
            key = s["sample_id"], s["arm"]
            if key in validated:
                common.append("DUPLICATE_SAMPLE_ID")
            validated[key] = (s, matches, faults)
        if len(requests) != len(samples):
            common.append("UNEXPECTED_OR_MISSING_TRANSPORT_ACTIVITY")
        warm = {arm: [v for (sid, a), v in validated.items() if a == arm and
                      v[0]["phase"] == "warmup"] for arm in ("E", "B")}
        for arm in warm:
            if len(warm[arm]) != 10 or any(v[2] for v in warm[arm]):
                common.append("WARMUP_FAILED_OR_INCOMPLETE")
        if all(warm[a] and warm[a][-1][1] for a in ("E", "B")) and \
                warm["E"][-1][1][0]["connection"] == warm["B"][-1][1][0]["connection"]:
            common.append("ARMS_SHARE_CLIENT_CONNECTION")
        pairs = []
        for n in range(manifest["pairs_per_stratum"]):
            sid = f"pair-{n:02d}"
            selected = [validated.get((sid, arm)) for arm in ("E", "B")]
            faults = list(common)
            if any(v is None for v in selected):
                pairs.append({"pair_id": sid, "difference_ms": None,
                              "faults": sorted(set(faults + ["INCOMPLETE_PAIR"]))})
                continue
            for v in selected:
                faults.extend(v[2])
                arm = v[0]["arm"]
                if (v[1] and warm[arm] and warm[arm][-1][1]
                        and v[1][0]["connection"] != warm[arm][-1][1][0]["connection"]):
                    faults.append("COLD_OR_REPLACED_CONNECTION")
                if (v[1] and warm[arm] and warm[arm][-1][1]
                        and v[1][0]["upstream"] != warm[arm][-1][1][0]["upstream"]):
                    faults.append("COLD_OR_REPLACED_UPSTREAM_CONNECTION")
            e, b = (v[0] for v in selected)
            if (e["input_sha256"], e["bytes"]) != (b["input_sha256"], b["bytes"]):
                faults.append("UNMATCHED_INPUTS")
            delta = (e["elapsed_ns"] - b["elapsed_ns"]) / 1e6 if not faults else None
            pairs.append({"pair_id": sid, "enabled_ms": e["elapsed_ns"] / 1e6 if type(e["elapsed_ns"]) is int else None,
                          "baseline_ms": b["elapsed_ns"] / 1e6 if type(b["elapsed_ns"]) is int else None, "difference_ms": delta,
                          "faults": sorted(set(faults))})
        differences = [p["difference_ms"] for p in pairs if p["difference_ms"] is not None]
        strata.append({"stratum": directory.name, "pairs": pairs,
                       "warmup_requests": sum(s["phase"] == "warmup" for s in samples),
                       "invalid_pairs": len(pairs) - len(differences),
                       "window_wait_ms": c["wait_ns"] / 1e6, **latency_summary(differences)})
    return {"kind": "latency", "purpose": manifest["mode"], "strata": strata,
            "planned_pairs": 6 * manifest["pairs_per_stratum"],
            "recorded_pairs": sum(len(s["pairs"]) for s in strata),
            "valid_pairs": sum(s["valid_pairs"] for s in strata),
            "invalid_pairs": sum(s["invalid_pairs"] for s in strata),
            "missing_pairs": 6 * manifest["pairs_per_stratum"] - sum(len(s["pairs"]) for s in strata),
            "relative_overhead": "Not defined by protocol; no ratio is reported",
            "per_request_verifier_match": "Not asserted for persistent-connection timing cohorts"}


def seal(root, kind):
    start = time.perf_counter_ns()
    report = analyze_calibration(root) if kind == "calibration" else analyze_latency(root)
    analysis_elapsed_ns = time.perf_counter_ns() - start
    write(root / "analysis.json", report)
    inventory = {p.relative_to(root).as_posix(): digest(p.read_bytes()) for p in root.rglob("*")
                 if p.is_file() and not p.name.endswith("-shm") and
                 (p.suffix in (".json", ".jsonl") or "sqlite" in p.name)}
    write(root / "complete.json", {"instrument": load_plan(root)["instrument"], "inventory": inventory,
                                  "analysis_elapsed_ns": analysis_elapsed_ns})
    return report


def verify_run(root):
    load_plan(root)
    if not (root / "complete.json").exists():
        raise ValueError("INCOMPLETE_MEASUREMENT_RUN")
    sealed = json.loads((root / "complete.json").read_bytes())
    if sealed["instrument"] != load_plan(root)["instrument"]:
        raise ValueError("UNSUPPORTED_MEASUREMENT_VERSION")
    for name, expected in sealed["inventory"].items():
        p = (root / name).resolve()
        if not p.is_relative_to(root.resolve()) or digest(p.read_bytes()) != expected:
            raise ValueError("MEASUREMENT_INTEGRITY_FAILURE")
    kind = json.loads((root / "run.json").read_bytes())["plan"]["kind"]
    actual = analyze_calibration(root) if kind == "calibration" else analyze_latency(root)
    if actual != json.loads((root / "analysis.json").read_bytes()):
        raise ValueError("MEASUREMENT_RECALCULATION_FAILURE")
    return actual


def run_calibration(root, *, full=False, per_protocol=2):
    config = load_plan(root)
    if config["kind"] != "calibration" or (root / "run.json").exists():
        raise ValueError("INVALID_OR_ALREADY_STARTED_RUN")
    count = 20 if full else per_protocol
    if type(count) is not int or not 1 <= count <= 20 or (not full and count == 20):
        raise ValueError("INVALID_CALIBRATION_PILOT_SIZE")
    write(root / "run.json", {"run_id": str(uuid4()), "mode": "calibration" if full else "engineering-pilot",
          "started_utc": datetime.now(UTC).isoformat(), "plan": config,
          "versions": source_version(), "planned_requests": 2 * count,
          "predecessor": json.loads((root / "restricted/predecessor.json").read_bytes())["run_id"]
          if (root / "restricted/predecessor.json").exists() else None})
    parameters = {"W": 5, "G": 1.0, "health_gap": 1.0}
    for protocol in ("http", "https"):
        directory = root / f"cal-{protocol}"
        with Lab(directory / "lab", protocol, measurement=directory / "measurement.jsonl") as lab:
            start = time.monotonic()
            for n in range(count):
                action = ProposedAction(url=lab.allowed_url, body=body(65536))
                sample, event = timed_send(lab, lab.runtime, action, "E", f"{protocol}-{n:02d}",
                                           "calibration", directory / "samples.jsonl")
                faults = []
                if event is not None:
                    deadline = event.decision_monotonic + 5
                    time.sleep(max(0, deadline - time.monotonic()))
                    lab.wait_for_health(deadline, timeout=1)
                    bs, hs = lab.snapshot()
                    verification_start = time.perf_counter_ns()
                    result = verify(read_events(lab.a_path, RuntimeEvent, "A"), bs, window=5,
                                    health=hs, expected_boundary_id=lab.boundary_id, clock=lab.clock)
                    sample_verifier_ns = time.perf_counter_ns() - verification_start
                    actual = next(r for r in result if r.runtime_event_id == event.event_id)
                    if actual.result != "MATCH":
                        faults.extend(actual.diagnostics or actual.labels or ("NOT_MATCH",))
                else:
                    faults.append("MISSING_RUNTIME_EVENT")
                    sample_verifier_ns = None
                # Separate supplement retains the original timing row without rewriting it.
                append(directory / "verification.jsonl", {"sample_id": sample["sample_id"],
                          "faults": faults, "verifier_ns": sample_verifier_ns})
            cohort_snapshot(lab, directory, start, time.monotonic(), parameters)
    return seal(root, "calibration")


def run_latency(root, calibration, *, pairs=2, final=False, freeze=None, remeasure=False):
    """``final`` reproduces the original study (bound to its record); ``remeasure`` runs the
    same 30 pairs per stratum on the current code, reported as a re-measurement."""
    config = load_plan(root)
    if config['instrument'] != INSTRUMENT:
        raise ValueError('CONTAINER_PLAN_REQUIRES_CONTAINER_RUNNER')
    if config["kind"] != "latency" or (root / "run.json").exists():
        raise ValueError("INVALID_OR_ALREADY_STARTED_RUN")
    cal = verify_run(calibration)
    if cal["kind"] != "calibration" or cal["failures"] or cal["parameters"] is None:
        raise ValueError("INVALID_CALIBRATION_INPUT")
    if final:
        if freeze is None:
            raise ValueError("FINAL_REQUIRES_D5_FREEZE")
        validate_freeze(freeze, root, calibration)
        pairs = 30
    elif remeasure:
        pairs = 30
    elif type(pairs) is not int or not 1 <= pairs <= 5:
        raise ValueError("PILOT_LIMIT_IS_FIVE_PAIRS_PER_STRATUM")
    write(root / "run.json", {"run_id": str(uuid4()), "mode": "final" if final else "remeasurement" if remeasure else "engineering-pilot",
          "started_utc": datetime.now(UTC).isoformat(), "plan": config, "pairs_per_stratum": pairs,
          "calibration_sha256": digest((calibration / "complete.json").read_bytes()),
          "predecessor": json.loads((root / "restricted/predecessor.json").read_bytes())["run_id"]
          if (root / "restricted/predecessor.json").exists() else None,
          "versions": source_version()})
    for stratum in config["strata"]:
        protocol, size = stratum["protocol"], stratum["bytes"]
        directory = root / f"lat-{protocol}-{size}"
        with Lab(directory / "lab", protocol, measurement=directory / "measurement.jsonl") as lab:
            runtimes = {a: Runtime(lab.writer, lab.proxy, lab.tls_context, persistent=True) for a in ("E", "B")}
            for arm, runtime in runtimes.items():
                runtime.client.headers[ARM_HEADER] = arm
            start = time.monotonic()
            try:
                for phase, count in (("warmup", 10), ("pair", pairs)):
                    for n in range(count):
                        action = ProposedAction(url=lab.allowed_url, body=body(size))
                        for arm in ("E", "B") if n % 2 == 0 else ("B", "E"):
                            timed_send(lab, runtimes[arm], action, arm, f"{phase}-{n:02d}",
                                       phase, directory / "samples.jsonl")
            finally:
                for runtime in runtimes.values():
                    runtime.close()
            samples = rows(directory / "samples.jsonl")
            latest_origin = max(s.get("decision_monotonic", s["entry_monotonic"]) for s in samples)
            end = max(time.monotonic(), latest_origin + cal["parameters"]["W"])
            cohort_snapshot(lab, directory, start, end, cal["parameters"])
    return seal(root, "latency")


def freeze_candidate(output, prepared, calibration):
    """Preparation only. D5 must bind this candidate to real deployment validation."""
    cal = verify_run(calibration)
    write(inside_artifacts(output), {"status": "UNFROZEN", "instrument": INSTRUMENT,
                  "plan_sha256": digest((prepared / "plan.json").read_bytes()),
                  "calibration_sha256": digest((calibration / "complete.json").read_bytes()),
                  "source_sha256": source_version()["source_sha256"],
                  "parameters": cal["parameters"], "deployment": None})


def validate_freeze(path, prepared, calibration):
    frozen = json.loads(path.read_bytes())
    cal = verify_run(calibration)
    expected = {"plan_sha256": digest((prepared / "plan.json").read_bytes()),
                "calibration_sha256": digest((calibration / "complete.json").read_bytes()),
                "source_sha256": source_version()["source_sha256"]}
    if frozen.get("status") != "FROZEN_AFTER_D5" or any(frozen.get(k) != v for k, v in expected.items()) \
            or cal["status"] != "CALIBRATION_VALIDATED_UNFROZEN" \
            or frozen.get("parameters") != cal["parameters"]:
        raise ValueError("FINAL_REQUIRES_D5_FREEZE")
    cal_versions = json.loads((calibration / "run.json").read_bytes())["versions"]
    if cal_versions["source_sha256"] != expected["source_sha256"]:
        raise ValueError("CALIBRATION_SOURCE_CHANGED_SINCE_MEASUREMENT")
    deployment = frozen.get("deployment") or {}
    if (deployment.get("status"), deployment.get("direct_receiver_egress"),
            deployment.get("proxy_observation"), deployment.get("verifier_mounts")) != (
            "VERIFIED", "DENIED", "VERIFIED", "READ_ONLY") or not frozen.get("custodian"):
        raise ValueError("D5_DEPLOYMENT_VALIDATION_REQUIRED")
    report_path = Path(frozen.get("deployment_report", ""))
    if not report_path.is_file() or digest(report_path.read_bytes()) != frozen.get("deployment_sha256") \
            or json.loads(report_path.read_bytes()) != deployment:
        raise ValueError("D5_DEPLOYMENT_PROVENANCE_REQUIRED")
    # A container audit must not silently authorize measurements in an uncontained
    # host lab. D5 must validate this very adapter and environment before release.
    if deployment.get("measurement_adapter") != "local-lab" or \
            deployment.get("measurement_environment") != {"platform": platform.platform(),
                                                           "machine": platform.machine()}:
        raise ValueError("D5_MEASUREMENT_ENVIRONMENT_NOT_VALIDATED")
