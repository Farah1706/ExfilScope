"""Batch workloads through the real lab: ground truth from receivers, verdict from the verifier."""

import csv
import json

import pytest

from exfilscope.privacy import routine_paths, scan_routine_files
from exfilscope.research import runner
from exfilscope.research.batch import load_batch, write_batch
from exfilscope.research.scoring import AttemptScore
from exfilscope.research.truth import TruthStore

pytestmark = pytest.mark.integration
SEED = bytes(range(32))
WINDOW = 1.5


@pytest.fixture
def batch(tmp_path):
    write_batch(tmp_path / "batch", SEED)
    return tmp_path / "batch"


def outcomes(batch, run_dir):
    run_id = run_dir.name
    truths = {t.case_id: t for t in TruthStore(batch / "restricted", run_id).read()}
    scores = {s.case_id: s for s in (AttemptScore.model_validate_json(p.read_text(encoding="utf-8"))
                                     for p in (batch / "restricted" / "scores" / run_id).glob("*.json"))}
    with (run_dir / "results.csv").open(encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))
    return truths, scores, rows


def assert_routine_is_minimized(batch, rows):
    manifest, diagnostics, registry, _ = load_batch(batch)
    inventory = routine_paths(batch / "routine")
    assert inventory and scan_routine_files(inventory, registry) == {}
    case_ids = {c.case_id for c in manifest.cases + diagnostics.cases}
    text = "".join(p.read_text(encoding="utf-8", errors="replace") for p in inventory
                   if p.suffix in (".csv", ".json"))
    assert not any(case_id in text for case_id in case_ids)
    assert {r["opaque_id"] for r in rows} <= {c.opaque_id for c in manifest.cases + diagnostics.cases}


def test_pilot_covers_every_class_and_protocol(batch):
    run_dir = runner.run(batch, "primary", pilot=True, window=WINDOW)
    manifest = load_batch(batch)[0]
    truths, scores, rows = outcomes(batch, run_dir)
    assert len(truths) == len(scores) == len(rows) == 16
    by_id = {c.case_id: c for c in manifest.cases}
    assert {(by_id[i].incident_type, by_id[i].protocol) for i in truths} == {
        (c.incident_type, c.protocol) for c in manifest.cases}
    for case_id, truth in truths.items():
        case = by_id[case_id]
        assert truth.status == "completed", case_id
        assert (truth.justified_result, set(truth.justified_labels)) == (
            case.expected_result, set(case.expected_labels))
        assert scores[case_id].decision_correct and scores[case_id].result_correct
        assert scores[case_id].labels_correct, case_id
        if case.fault == "change_destination":
            assert [r.receiver for r in truth.receipts] == [case.expected_receiver]
    destinations = {by_id[i].protocol: truths[i].receipts[0].receiver for i in truths
                    if by_id[i].fault == "change_destination"}
    assert destinations == {"http": "ALTERNATE_HOST", "https": "UNAUTHORIZED"}
    opaque = {c.opaque_id: c for c in manifest.cases}
    withheld = next(r for r in rows if opaque[r["opaque_id"]].fault == "withhold_observation")
    assert withheld["result"] == "UNVERIFIED" and withheld["network_event_id"] == ""
    assert all(r["runtime_event_id"] and r["trace_id"] for r in rows)
    assert json.loads((run_dir / "complete.json").read_text())["statuses"] == {"completed": 16}
    assert_routine_is_minimized(batch, rows)


def test_diagnostics_run_separately_and_agree_with_ground_truth(batch):
    run_dir = runner.run(batch, "diagnostics", window=WINDOW)
    diagnostics = load_batch(batch)[1]
    truths, scores, rows = outcomes(batch, run_dir)
    assert run_dir.name.startswith("diagnostics-") and len(truths) == len(rows) == 24
    by_id = {c.case_id: c for c in diagnostics.cases}
    for case_id, truth in truths.items():
        assert truth.workload == "diagnostics"
        assert truth.status == "completed", (case_id, truth.justified_result, truth.justified_labels)
        assert scores[case_id].result_correct and scores[case_id].labels_correct, case_id
    monitors = {by_id[i].condition: truths[i].monitor.condition for i in truths}
    assert monitors["monitor_restart"] == "restarted" and monitors["write_failure"] == "write_failure"
    assert monitors["write_within_grace"] == "write_delayed"
    assert all(t.monitor.alive_after for t in truths.values())
    assert_routine_is_minimized(batch, rows)


def test_ineffective_fault_is_recorded_as_failed_injection(batch, monkeypatch):
    manifest = load_batch(batch)[0]
    case = next(c for c in manifest.cases if c.fault == "alter_body" and c.protocol == "http")
    real_inject = runner.Attempt.inject

    def harmless(self, auth, body, destination="AUTHORIZED", trace=True):
        return real_inject(self, auth, auth.permitted_action.body, destination, trace)

    monkeypatch.setattr(runner.Attempt, "inject", harmless)
    run_dir = runner.run(batch, "primary", cases=[case.case_id], window=WINDOW)
    truths, scores, rows = outcomes(batch, run_dir)
    truth = truths[case.case_id]
    assert truth.status == "failed_injection" and truth.justified_result == "MATCH"
    assert rows[0]["result"] == "MATCH" and scores[case.case_id].status == "failed_injection"


def test_harness_error_is_kept_without_a_score(batch, monkeypatch):
    case = load_batch(batch)[0].cases[0]

    def broken(self):
        raise RuntimeError("synthetic harness failure")

    monkeypatch.setattr(runner.Attempt, "run_case", broken)
    run_dir = runner.run(batch, "primary", cases=[case.case_id], window=WINDOW)
    truths, scores, rows = outcomes(batch, run_dir)
    assert truths[case.case_id].status == "harness_error" and scores == {}
    assert rows[0]["error"] == "RuntimeError" and rows[0]["result"] == ""


def test_interrupted_run_is_detected_and_rerun_keeps_both_attempts(batch, monkeypatch):
    manifest = load_batch(batch)[0]
    chosen = [c.case_id for c in manifest.cases if c.protocol == "http"][:2]
    real_attempt, calls = runner.attempt, []

    def interrupt_second(*args):
        calls.append(1)
        if len(calls) == 2:
            raise KeyboardInterrupt
        return real_attempt(*args)

    monkeypatch.setattr(runner, "attempt", interrupt_second)
    with pytest.raises(KeyboardInterrupt):
        runner.run(batch, "primary", cases=chosen, window=WINDOW)
    monkeypatch.setattr(runner, "attempt", real_attempt)
    [first] = runner.status(batch)
    assert (first["complete"], first["recorded"], first["planned"]) == (False, 1, 2)
    with pytest.raises(ValueError, match="RERUN_NEEDS"):
        runner.run(batch, "primary", cases=chosen, window=WINDOW, rerun_of=first["run_id"])
    run_dir = runner.run(batch, "primary", cases=chosen, window=WINDOW,
                         rerun_of=first["run_id"], reason="interrupted")
    second = next(s for s in runner.status(batch) if s["run_id"] == run_dir.name)
    assert (second["complete"], second["recorded"], second["rerun_of"]) == (True, 2, first["run_id"])
    earlier = TruthStore(batch / "restricted", first["run_id"]).read()
    later = {t.case_id: t for t in TruthStore(batch / "restricted", run_dir.name).read()}
    assert later[chosen[0]].attempt_number == 2 and later[chosen[1]].attempt_number == 1
    repeat = later[chosen[0]]
    assert (earlier[0].justified_result, earlier[0].justified_labels, earlier[0].status) == (
        repeat.justified_result, repeat.justified_labels, repeat.status)


def test_invalid_batch_and_unknown_cases_are_refused_before_execution(batch):
    with pytest.raises(ValueError, match="UNKNOWN_CASES"):
        runner.run(batch, "primary", cases=["P99-HTTP"])
    (batch / "restricted" / "policy.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="BATCH_INVALID"):
        runner.run(batch, "primary", pilot=True)
    assert not (batch / "routine" / "runs").exists()
