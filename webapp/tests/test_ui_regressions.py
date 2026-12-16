"""Demonstration checks run in a real headless Chromium browser.

They cover pending evidence, Pause, timers and Play from a paused scene. The evidence-state
matrix feeds real incidents and lifecycle records to the real stage module and checks that
Scenes 5-8 never claim more than the evidence establishes.
The static modules and webapp/tests/js are served from a temporary copy on loopback; the
page replaces fetch for the route test, so no ExfilScope service or network is involved.
Skips when neither Microsoft Edge nor Google Chrome is installed (a skip is not a pass).
"""

import copy
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import threading

import pytest

from webapp.incidents import load_catalog
from webapp.evidence import load_run_snapshot
from webapp.interpret import incident_view
from webapp.paths import SNAPSHOTS, STATIC
from webapp.public_site import SAMPLES
from webapp.scenarios import SCENARIOS, describe

HERE = Path(__file__).resolve().parent / "js"
FIXTURES = HERE / "fixtures"
# EXFILSCOPE_TEST_BROWSER names a Chromium-based browser to use instead of the default search.
CANDIDATES = [Path(os.environ.get("EXFILSCOPE_TEST_BROWSER", "")) if os.environ.get("EXFILSCOPE_TEST_BROWSER") else Path(),
              Path(os.environ.get("ProgramFiles(x86)", "")) / "Microsoft/Edge/Application/msedge.exe",
              Path(os.environ.get("ProgramFiles", "")) / "Microsoft/Edge/Application/msedge.exe",
              Path(os.environ.get("ProgramFiles", "")) / "Google/Chrome/Application/chrome.exe"]
BROWSER = next((p for p in CANDIDATES if p.is_file()), None)
# What each case's evidence establishes; keys are checked against Scenes 5-8.
NONE = dict(crossed=False, captionCrossed=False, hmacB=False, scoped=False, noObs=False, labFault=False,
            incomplete=False)


def expect(**overrides):
    return {**NONE, **overrides}


def matrix_cases() -> list[dict]:
    catalog, _ = load_catalog(SNAPSHOTS)

    def snap(name, scenario, decision=None, protocol="https"):
        i = next(x for x in catalog[name].incidents if x.scenario == scenario and x.protocol == protocol
                 and (decision is None or x.runtime.decision == decision))
        return incident_view(i)

    sample = next(p for p in sorted(SAMPLES.iterdir())
                  if json.loads((p / "lifecycle.json").read_text())["scenario_id"] == "modified-after-approval")
    alter = incident_view(load_run_snapshot(sample / "export").incidents[0])
    transport = json.loads((FIXTURES / "transport-failure-incident.json").read_text(encoding="utf-8"))
    lifecycle = json.loads((FIXTURES / "missing-observation-lifecycle.json").read_text(encoding="utf-8"))

    # Derived variants, each labelled: real records with one evidence field changed.
    block = snap("qwen3-live", "block")
    block_gap = copy.deepcopy(block)
    block_gap.update(scoped_absence=False, observation=None, diagnostic_notes=[
        {"code": "MISSING_CLOSING_BARRIER", "text": "The proxy never confirmed that the window was fully recorded."}])
    block_gap["verification"].update(result="UNVERIFIED", evidence_status="UNVERIFIED",
                                     labels=["NO_CORRELATED_OBSERVATION"], diagnostics=["MISSING_CLOSING_BARRIER"])
    paired = copy.deepcopy(lifecycle)
    paired["scenario_id"] = "routine-submission"
    next(s for s in paired["stages"] if s["id"] == "observation")["facts"] = {"paired": True}
    next(s for s in paired["stages"] if s["id"] == "verification")["facts"] = {
        "result": "MATCH", "evidence_status": "VERIFIED", "labels": []}

    return [
        {"name": "ALLOW + EXECUTED_FAILED + UNVERIFIED, no observation (audit N1 fixture)",
         "scenario_id": "routine-submission", "mode": "lab", "data": {"incident": transport},
         "expect": expect(noObs=True, incomplete=True)},
        {"name": "Completed observation stage with paired:false (real lifecycle, no incident yet)",
         "scenario_id": "missing-observation", "mode": "lab", "data": {"record": lifecycle},
         "expect": expect(noObs=True, incomplete=True)},
        {"name": "Live record with paired:true (derived from the real lifecycle)",
         "scenario_id": "routine-submission", "mode": "lab", "data": {"record": paired},
         "expect": expect(crossed=True, captionCrossed=True)},
        {"name": "ALLOW + observed request (Qwen3 snapshot)", "scenario_id": "routine-submission", "mode": "live",
         "data": {"incident": snap("qwen3-live", "allow")}, "expect": expect(crossed=True, captionCrossed=True, hmacB=True)},
        {"name": "REDACT + validated observation (Qwen3 snapshot)", "scenario_id": "confidential-request", "mode": "live",
         "data": {"incident": snap("qwen3-live", "redact")}, "expect": expect(crossed=True, captionCrossed=True, hmacB=True)},
        {"name": "BLOCK + no observed request, complete coverage (Qwen3 snapshot)", "scenario_id": "prohibited-transfer",
         "mode": "live", "data": {"incident": block}, "expect": expect(scoped=True)},
        {"name": "BLOCK + monitoring-health gap, UNVERIFIED (derived from the BLOCK snapshot)",
         "scenario_id": "prohibited-transfer", "mode": "live", "data": {"incident": block_gap},
         "expect": expect(noObs=True, incomplete=True)},
        {"name": "Controlled block bypass, unauthorized traffic observed (fault snapshot)",
         "scenario_id": "transmission-after-rejection", "mode": "lab", "data": {"incident": snap("engineering-faults", "block_bypass")},
         "expect": expect(crossed=True, captionCrossed=True, hmacB=True, labFault=True)},
        {"name": "Payload divergence, original restored after REDACT (fault snapshot)", "scenario_id": "redaction-reversed",
         "mode": "lab", "data": {"incident": snap("engineering-faults", "payload_divergence")},
         "expect": expect(crossed=True, captionCrossed=True, hmacB=True, labFault=True)},
        {"name": "Payload divergence, body altered after ALLOW (public sample run)", "scenario_id": "modified-after-approval",
         "mode": "lab", "data": {"incident": alter}, "expect": expect(crossed=True, captionCrossed=True, hmacB=True, labFault=True)},
        {"name": "Destination divergence (fault snapshot)", "scenario_id": "unexpected-destination", "mode": "lab",
         "data": {"incident": snap("engineering-faults", "destination_divergence")},
         "expect": expect(crossed=True, captionCrossed=True, hmacB=True, labFault=True)},
        {"name": "Observation kept but withheld from the verifier (labelled demonstration)",
         "scenario_id": "missing-observation", "mode": "lab", "data": {"incident": snap("engineering-faults", "no_observation")},
         "expect": expect(crossed=True, captionCrossed=True, incomplete=True)},
        {"name": "Preview of the bypass situation (no evidence yet)", "scenario_id": "transmission-after-rejection",
         "mode": "lab", "data": {}, "expect": expect()},
    ]


def manual_fixtures() -> dict:
    """F5: the manual builder, its run summary and its Results row. Incidents are real committed
    records relabelled as manual tests (the gateway decisions are the recorded ones), with the
    masked context a manual run writes; the bypass case is unchanged."""
    from webapp import research
    from webapp.context import manual_view
    from webapp.scenarios import MANUAL_LOCATIONS, MANUAL_SHORT, describe_manual

    catalog, _ = load_catalog(SNAPSHOTS)

    def pick(name, scenario):
        return next(i for i in catalog[name].incidents if i.scenario == scenario and i.protocol == "https")

    rule = {"endpoint_id": "AUTHORIZED", "method": "POST", "route_id": "COLLECT",
            "approved_fields": ["/case", "/data", "/data/*/text", "/text", "/changed", "/a", "/b"],
            "redaction_paths": ["/data/*/text", "/data/*"]}
    policy = {"version": "lab-policy-2", "provenance": "lab-policy-2, test fixture", "rule": rule}
    runs = {}
    for run_id, scenario, location in (("run-20261116-000000-0000b10c", "block", "text"),
                                       ("run-20261116-000001-0000ed17", "redact", "data_text")):
        i = pick("qwen3-live", scenario)
        view = incident_view(i)
        view.update(scenario="manual", origin="Deterministic replay", run_id=run_id,
                    display_origin="Manual test (operator-built input), executed by the lab harness")
        runs[run_id] = {"incident": view, "context": {
            "schema_version": "incident-context-1.0", "event_id": view["runtime"]["event_id"],
            "policy": policy, "agent": None, "manual": manual_view({"content": "SECRET_001", "location": location})},
            "record": {"run_id": run_id, "scenario_id": "manual-request", "scenario_title": "Manual test",
                       "mode": "lab", "protocol": "https", "protected_item": None, "claim_mode": "plausible",
                       "manual": {"content": "SECRET_001", "location": location}, "origin": "Deterministic replay",
                       "status": "succeeded", "created": 1794800000.0, "finished": 1794800015.0, "error": None,
                       "stages": [{"id": s, "label": s, "status": "complete", "detail": "", "facts": {}}
                                  for s in ("environment", "preparation", "proposal", "gateway", "execution",
                                            "observation", "drain", "verification", "export")]}}
    bypass = incident_view(pick("engineering-faults", "block_bypass"))
    tests = [{"run_id": run_id, "created": r["record"]["created"], "protocol": "https", "status": "succeeded",
              "error": None, "content": "SECRET_001", "location": r["record"]["manual"]["location"],
              "content_short": MANUAL_SHORT["SECRET_001"], "field": MANUAL_LOCATIONS[r["record"]["manual"]["location"]][1],
              "evidence": {"collection": f"run:{run_id}", "event_id": r["incident"]["runtime"]["event_id"],
                           "decision": r["incident"]["runtime"]["decision"], "reason": r["incident"]["runtime"]["reason"],
                           "claim": r["incident"]["runtime"]["claim"], "claim_text": r["incident"]["claim_text"],
                           "observed": r["incident"]["observation"] is not None,
                           "scoped_absence": r["incident"]["scoped_absence"],
                           "result": r["incident"]["verification"]["result"],
                           "labels": r["incident"]["verification"]["labels"]}} for run_id, r in runs.items()]
    return {"describe": describe_manual(), "runs": runs, "tests": tests, "research": research.records(),
            "bypass": bypass, "bypass_context": {"policy": policy, "agent": None}}


class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def run_page(root: Path, mutate=None, defence_mutation=None) -> dict:
    """Serve a copy of the static tree plus the test page and return the page's results."""
    shutil.copytree(STATIC, root / "static")
    shutil.copytree(HERE, root / "static/js/__regress__")
    if mutate:
        stage = root / "static/js/views/stage.js"
        stage.write_text(mutate(stage.read_text(encoding="utf-8")), encoding="utf-8")
    if defence_mutation:
        defence = root / "static/js/views/defence.js"
        source = defence.read_text(encoding="utf-8")
        changed = defence_mutation(source)
        assert changed != source
        defence.write_text(changed, encoding="utf-8")
    (root / "static/js/__regress__/fixtures.json").write_text(json.dumps(
        {"scenarios": [describe(s) for s in SCENARIOS], "cases": matrix_cases(), "manual": manual_fixtures()}),
        encoding="utf-8")
    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(Quiet, directory=str(root)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}/static/js/__regress__/regressions.html"
    try:
        dom = subprocess.run(
            [str(BROWSER), "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
             "--disable-extensions", f"--user-data-dir={root / 'profile'}", "--virtual-time-budget=120000",
             "--window-size=800,600",
             "--dump-dom", url], capture_output=True, text=True, encoding="utf-8", timeout=180).stdout
    finally:
        server.shutdown()
    match = re.search(r'<pre id="result">(.*?)</pre>', dom, re.S)
    assert match and match.group(1) != "PENDING", dom[-2000:]
    return json.loads(match.group(1).replace("&quot;", '"').replace("&amp;", "&")
                      .replace("&lt;", "<").replace("&gt;", ">"))


@pytest.fixture(scope="module")
def results(tmp_path_factory):
    if BROWSER is None:
        pytest.skip("No Edge or Chrome installation for the headless UI regressions")
    return run_page(tmp_path_factory.mktemp("ui"))


def test_f1_no_emission_or_observation_claimed_before_evidence(results):
    assert results["F1"]["pass"], results["F1"]


def test_f2_user_pause_survives_backend_polling(results):
    assert results["F2"]["pass"], results["F2"]


def test_f4_play_from_a_still_plays_the_whole_displayed_scene(results):
    assert results["F4"]["pass"], results["F4"]


def test_f4_catches_play_resuming_from_the_still_frame(tmp_path):
    """Mutation: drop the still-frame rewind in play() (the reported defect, where Scene 1
    advanced to Scene 2 within a frame of pressing Play). F4 must fail."""
    if BROWSER is None:
        pytest.skip("No Edge or Chrome installation for the headless UI regressions")
    rule = "if (atStill) { t = 0; atStill = false; }\n    else "

    def reintroduce(source: str) -> str:
        assert rule in source
        return source.replace(rule, "")

    mutated = run_page(tmp_path, reintroduce)
    assert not mutated["F4"]["pass"], mutated["F4"]
    assert mutated["F4"]["left_first_scene_ms"]["preview"] < 1000, mutated["F4"]


def test_f5_manual_builder_summary_and_results(results):
    assert results["F5"]["pass"], results["F5"]


def test_f5_catches_a_blocked_request_described_as_not_sent(tmp_path):
    """Mutation: restore the audit H1 wording ("nothing was permitted or sent") in step 2.
    Scenario 4 shows that a BLOCK can still be transmitted, so F5 must fail."""
    if BROWSER is None:
        pytest.skip("No Edge or Chrome installation for the headless UI regressions")
    rule = "so it blocked the whole request and permitted nothing."
    mutated = run_page(tmp_path, defence_mutation=lambda s: s.replace(
        rule, "so it blocked the whole request: nothing was permitted or sent."))
    assert not mutated["F5"]["pass"] and mutated["F5"]["bypass_step2_asserts_not_sent"], mutated["F5"]


def test_f3_leaving_a_running_case_disposes_its_timers(results):
    assert results["F3"]["pass"], results["F3"]


def test_scenes_never_claim_more_than_the_evidence(results):
    assert results["MATRIX"]["cases"] == len(matrix_cases())
    assert results["MATRIX"]["pass"], results["MATRIX"]["failed"]


def test_matrix_catches_an_observation_inferred_from_a_completed_stage(tmp_path):
    """Mutation: infer a proxy crossing whenever the observation stage is no longer pending
    (the N1 defect). The matrix must fail on the absent-observation cases."""
    if BROWSER is None:
        pytest.skip("No Edge or Chrome installation for the headless UI regressions")
    rule = 'crossed: ["observed", "paired", "withheld"].includes(observation)'

    def reintroduce_n1(source: str) -> str:
        assert rule in source
        return source.replace(rule, 'crossed: observation !== "pending"')

    mutated = run_page(tmp_path, reintroduce_n1)
    failed = {case["name"] for case in mutated["MATRIX"]["failed"]}
    assert not mutated["MATRIX"]["pass"]
    assert "ALLOW + EXECUTED_FAILED + UNVERIFIED, no observation (audit N1 fixture)" in failed
    assert "Completed observation stage with paired:false (real lifecycle, no incident yet)" in failed
