"""Actual HTTP/HTTPS timing, warmed pools, closure and independent instrument records."""

import json
import shutil

import pytest

from exfilscope.research.performance import (prepare, run_calibration, run_latency, verify_run,
    rows, timed_send, body, cohort_snapshot, analyze_calibration, analyze_latency)
from exfilscope.contracts import ProposedAction
from exfilscope.lab import Lab
from exfilscope.privacy import scan_routine_files, routine_paths

pytestmark = pytest.mark.integration


def test_calibration_and_paired_latency_real_protocols(tmp_path):
    cal = prepare(tmp_path / "calibration", bytes(range(32)), "calibration")
    candidate = run_calibration(cal, per_protocol=1)
    assert candidate["status"] == "ENGINEERING_CANDIDATE"
    assert not candidate["failures"]
    assert candidate["parameters"]["W"] >= 5
    lat = prepare(tmp_path / "latency", bytes(reversed(range(32))), "latency")
    report = run_latency(lat, cal, pairs=1)
    assert report == verify_run(lat)
    assert report["valid_pairs"] == 6 and report["invalid_pairs"] == 0
    assert len(report["strata"]) == 6
    assert all(s["warmup_requests"] == 20 and len(s["pairs"]) == 1 for s in report["strata"])
    for directory in lat.glob("lat-*"):
        measurements = rows(directory / "samples.jsonl")
        cohort = json.loads((directory / "cohort.json").read_bytes())
        latest_origin = max(s.get("decision_monotonic", s["entry_monotonic"]) for s in measurements)
        assert cohort["end"] >= latest_origin + cohort["parameters"]["W"]
        assert len(measurements) == 22
        assert [s["arm"] for s in measurements[:4]] == ["E", "B", "B", "E"]
        from exfilscope.ledger import read_events
        from exfilscope.contracts import RuntimeEvent, ObservedEvent
        a = read_events(directory / "lab/ledger_a/runtime.sqlite", RuntimeEvent, "A")
        b = read_events(directory / "lab/ledger_b/network.sqlite", ObservedEvent, "B")
        assert len(a) == len(b) == 11  # no baseline events in either ledger
        baseline = {s["trace_id"] for s in measurements if s["arm"] == "B"}
        assert not baseline & {str(e.trace_id) for e in a + b}
        assert all(s["elapsed_ns"] > 0 for s in measurements)
    original = (lat / "analysis.json").read_bytes()
    with pytest.raises(ValueError, match="ALREADY_STARTED"):
        run_latency(lat, cal, pairs=1)
    assert original == (lat / "analysis.json").read_bytes()
    # Mutated copies are explicitly software fault fixtures. The successful network
    # run is preserved; no new observations are claimed for these altered inputs.
    for mutation, expected in [("zero", "INVALID_DURATION"), ("input", "UNMATCHED_INPUTS"),
            ("clock", "INCOMPATIBLE_CLOCK_DOMAIN"), ("duplicate", "DUPLICATE_SAMPLE_ID"),
            ("warmup", "WARMUP_FAILED_OR_INCOMPLETE"), ("missing", "MISSING_COMMIT_INSTRUMENTATION"),
            ("cold", "COLD_OR_REPLACED_CONNECTION"),
            ("upstream", "COLD_OR_REPLACED_UPSTREAM_CONNECTION"),
            ("horizon", "INCOMPLETE_OBSERVATION_HORIZON")]:
        fixture = tmp_path / ("fault-fixture-" + mutation)
        shutil.copytree(lat, fixture)
        directory = next(fixture.glob("lat-*"))
        samples = rows(directory / "samples.jsonl")
        baseline = next(s for s in samples if s["phase"] == "pair" and s["arm"] == "B")
        if mutation == "zero":
            baseline["elapsed_ns"] = 0
        elif mutation == "input":
            baseline["input_sha256"] = "0" * 64
        elif mutation == "clock":
            baseline["clock_domain_id"] = "OTHER_CLOCK"
        elif mutation == "duplicate":
            samples.append(dict(baseline))
        elif mutation == "warmup":
            samples[0]["status"] = 500
        journal = rows(directory / "measurement.jsonl")
        if mutation == "missing":
            journal = journal[1:]
        elif mutation == "cold":
            next(r for r in journal if r["kind"] == "request" and
                 r["transport"]["trace_id"] == baseline["trace_id"])["connection"] = "replacement"
        elif mutation == "horizon":
            cohort_path = directory / "cohort.json"
            shortened = json.loads(cohort_path.read_bytes())
            shortened["end"] = max(s["completion_monotonic"] for s in samples)
            cohort_path.write_text(json.dumps(shortened))
        elif mutation == "upstream":
            next(r for r in journal if r["kind"] == "connection" and
                 r["trace_id"] == baseline["trace_id"])["upstream"] = ["replacement", 0]
        (directory / "samples.jsonl").write_text("".join(json.dumps(s) + "\n" for s in samples))
        (directory / "measurement.jsonl").write_text("".join(json.dumps(r) + "\n" for r in journal))
        faulty = analyze_latency(fixture)
        assert faulty["invalid_pairs"] == 1
        assert any(expected in p["faults"] for s in faulty["strata"] for p in s["pairs"])
    (lat / "analysis.json").write_bytes(original + b" ")
    with pytest.raises(ValueError, match="INTEGRITY"):
        verify_run(lat)


def test_delayed_commit_restart_and_privacy_are_not_silently_accepted(tmp_path):
    root = prepare(tmp_path / "disrupted", bytes(range(32)), "calibration")
    from exfilscope.research.files import write
    write(root / "run.json", {"mode": "engineering-pilot", "planned_requests": 2})
    directory = root / "cal-http"
    with Lab(directory / "lab", measurement=directory / "measurement.jsonl") as lab:
        lab.process.terminate()
        lab.process.wait(timeout=5)
        lab.restart_monitor({"EXFILSCOPE_TEST_REQUEST_WRITE_DELAY": "0.25"})
        import time
        start = time.monotonic()
        action = ProposedAction(url=lab.allowed_url, body=body(1024))
        sample, _ = timed_send(lab, lab.runtime, action, "E", "http-00", "calibration",
                               directory / "samples.jsonl")
        cohort_snapshot(lab, directory, start, time.monotonic(), {"W": 5, "G": 1, "health_gap": 1})
        assert scan_routine_files(routine_paths(directory), lab.registry) == {}
    journal = rows(directory / "measurement.jsonl")
    request = next(r for r in journal if r["kind"] == "request")
    assert request["committed"] - request["observed"] >= 0.25
    report = analyze_calibration(root)
    assert report["status"] == "INVALID_CALIBRATION"
    assert "MONITOR_RESTART" in report["attempts"][0]["faults"]
    # A missing health entry cannot turn failure into a valid candidate.
    path = directory / "measurement.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in journal[1:]) + "\n")
    assert "MISSING_COMMIT_INSTRUMENTATION" in analyze_calibration(root)["attempts"][0]["faults"]
