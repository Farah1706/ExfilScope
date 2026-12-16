"""Engineering timing fixtures; none is represented as a network observation."""

import copy
import json
import math

import pytest

from exfilscope.research.performance import (body, plan, bounds, latency_summary, prepare,
    load_plan, sample_faults, verify_run, run_latency, source_version, validate_freeze)


def test_methodology_allocations_and_deterministic_order():
    seed = bytes(range(32))
    p = plan(seed, "latency")
    assert p == plan(seed, "latency")
    assert p["strata"] != plan(bytes(reversed(seed)), "latency")["strata"]
    assert p["total_measured_requests"] == 360
    assert p["total_warmups"] == 120
    assert len(p["strata"]) * p["pairs_per_stratum"] == 180
    c = plan(seed, "calibration")
    assert c["total_measured_requests"] == 40
    assert [s["requests"] for s in c["strata"]] == [20, 20]
    assert all(s["bytes"] == 65536 for s in c["strata"])


@pytest.mark.parametrize("size", [1024, 8192, 65536])
def test_exact_utf8_body_sizes_and_supported_schema(size):
    assert len(body(size).encode()) == size
    assert set(json.loads(body(size))) == {"text"}
    assert "SYN" not in body(size)


def test_exact_calibration_formulas():
    assert bounds([0.01, 0.02], [0.1, 0.11]) == {"W": 5, "G": 1.0, "health_gap": 0.3}
    assert bounds([0.8], [0.4]) == {"W": 6, "G": 1.6, "health_gap": 0.8}
    assert bounds([1.2], [0.1])["W"] == math.ceil(2 + 2.4 + 0.6)


@pytest.mark.parametrize("delays,intervals", [([], [0.1]), ([0.1], []), ([-1], [0.1]),
                         ([float('nan')], [0.1]), ([0.1], [0]), ([0.1], [float('inf')])])
def test_invalid_calibration_data(delays, intervals):
    with pytest.raises(ValueError, match="INVALID_CALIBRATION"):
        bounds(delays, intervals)


def test_latency_statistics_preserve_negative_differences_and_no_zero_denominator():
    result = latency_summary([-2, -1, 1, 2])
    assert result["median_difference_ms"] == 0
    assert result["iqr_ms"] == 2.5
    assert latency_summary([])["median_difference_ms"] is None
    assert latency_summary([1])["iqr_ms"] is None
    with pytest.raises(ValueError):
        latency_summary([float('nan')])


def timing_fixture():
    s = {"arm": "B", "error": None, "status": 200, "elapsed_ns": 1000, "bytes": 1024,
         "host_id": "HOST", "clock_domain_id": "CLOCK", "entry_monotonic": 1.0,
         "send_monotonic": 1.1, "completion_monotonic": 2.0}
    r = {"arm": "B", "observed": 1.2, "commit_started": 1.3, "committed": 1.4,
         "transport": {"host_id": "HOST", "clock_domain_id": "CLOCK", "request_size": 1024,
                       "anomalies": []}}
    c = {"now": 3.0, "clock": {"host_id": "HOST", "clock_domain_id": "CLOCK"}}
    return s, r, c


@pytest.mark.parametrize("failure", ["missing", "duplicate", "clock", "late", "commit", "timeout", "zero", "size"])
def test_sample_failures_are_explicit(failure):
    s, r, c = timing_fixture()
    assert sample_faults(s, [r], c) == []
    matches = [r]
    if failure == "missing":
        matches = []
    elif failure == "duplicate":
        matches *= 2
    elif failure == "clock":
        r["transport"]["clock_domain_id"] = "OTHER"
    elif failure == "late":
        r["observed"] = 4
    elif failure == "commit":
        r["committed"] = 0
    elif failure == "timeout":
        s["error"] = "ReadTimeout"
    elif failure == "zero":
        s["elapsed_ns"] = 0
    else:
        r["transport"]["request_size"] = 8192
    assert sample_faults(s, matches, c)


def test_preparation_is_write_once_reproducible_and_incomplete_is_detected(tmp_path):
    root = prepare(tmp_path / "run", bytes(range(32)), "latency")
    original = load_plan(root)
    with pytest.raises(FileExistsError):
        prepare(root, bytes(range(32)), "latency")
    with pytest.raises(ValueError, match="INCOMPLETE"):
        verify_run(root)
    with pytest.raises(ValueError, match="PREDECESSOR_AND_REASON"):
        prepare(tmp_path / "invalid-rerun", bytes(range(32)), "latency", rerun_of=root)
    (root / "run.json").write_text(json.dumps({"run_id": "00000000-0000-0000-0000-000000000001",
                                               "plan": original}))
    repeat = prepare(tmp_path / "repeat", bytes(range(32)), "latency", rerun_of=root,
                     reason="Engineering interruption fixture")
    link = json.loads((repeat / "restricted/predecessor.json").read_bytes())
    assert link["run_id"] == "00000000-0000-0000-0000-000000000001"
    assert link["reason"] == "Engineering interruption fixture"
    changed = copy.deepcopy(original)
    changed["pairs_per_stratum"] = 2
    (root / "plan.json").write_text(json.dumps(changed))
    with pytest.raises(ValueError, match="REPRODUCIBLE"):
        load_plan(root)


def test_final_freeze_requires_real_calibration_and_d5(tmp_path, monkeypatch):
    from exfilscope.research import performance as p
    prepared = prepare(tmp_path / "prepared", bytes(range(32)), "latency")
    cal = tmp_path / "cal"
    cal.mkdir()
    (cal / "complete.json").write_text("{}")
    monkeypatch.setattr(p, "verify_run", lambda _: {"status": "ENGINEERING_CANDIDATE",
        "kind": "calibration", "failures": [], "parameters": {"W": 5, "G": 1, "health_gap": .3}})
    with pytest.raises(ValueError, match="FINAL_REQUIRES_D5"):
        run_latency(prepared, cal, final=True)
    frozen = tmp_path / "freeze.json"
    frozen.write_text('{"status":"UNFROZEN"}')
    with pytest.raises(ValueError, match="FINAL_REQUIRES_D5"):
        validate_freeze(frozen, prepared, cal)
    assert not (prepared / "run.json").exists()


def test_provenance_has_versions_and_no_machine_specific_source_paths():
    result = source_version()
    assert len(result["source_sha256"]) == 64
    assert "timer_resolution_seconds" in result
    assert "Users" not in json.dumps(result)
