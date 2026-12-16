"""Examiner view: masked incident context, its binding to the evidence, and its routes."""

import hashlib
import json

from fastapi.testclient import TestClient
import pytest

from exfilscope.registry import Registry
from webapp import context, readiness, server
from webapp.paths import ROOT, SNAPSHOTS
from webapp.runs import RunManager
from webapp.scenarios import BY_ID, SCENARIOS

TOKEN = "defence-launch-token-0123456789abcd"
BASE = "http://127.0.0.1:8600"
HEADERS = {"Origin": BASE, "X-ExfilScope": "1"}
REGISTRY = Registry.load(ROOT / "data/registry.json")
REDACT_HTTPS = "1a18e9b4-662e-4cfb-a0de-552c6a3cfd04"  # qwen3-live snapshot, live REDACT, HTTPS


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(readiness, "check", lambda: {"items": [], "modes": {}})
    manager = RunManager(runs=tmp_path / "runs", command=["unused"])
    app = server.create_app(token=TOKEN, port=8600, manager=manager)
    with TestClient(app, base_url=BASE) as c:
        assert c.post("/api/session", json={"token": TOKEN}, headers=HEADERS).status_code == 200
        yield c
    manager.shutdown()


def test_mask_replaces_every_registered_value_with_its_id():
    values = [i.value for i in REGISTRY.items]
    masked = context.mask({"body": {"data": [{"text": f"x {values[0]} y"}], values[1]: values[2]}},
                          REGISTRY)
    assert masked == {"body": {"data": [{"text": "x [[SECRET_001]] y"}],
                               "[[SECRET_002]]": "[[SECRET_003]]"}}
    assert not REGISTRY.contains(json.dumps(masked))


def test_build_refuses_a_context_that_still_holds_a_registered_value():
    policy = {"version": "lab-policy-2", "rule": None, "provenance": "test"}
    leaked = {"mode": "stub", "case": "redact", "query": REGISTRY.items[0].value, "instruction": "",
              "model": "m", "model_digest": None, "retrieved_source_refs": [], "worker_status": "S",
              "proposal_masked": None, "model_sets": "", "python_sets": [], "transcript_sha256": "0" * 64}
    with pytest.raises(ValueError, match="UNMASKED_VALUE_IN_CONTEXT"):
        context.build(REDACT_HTTPS, policy, leaked, REGISTRY)


def test_committed_contexts_are_bound_to_the_unchanged_snapshots_and_masked():
    for name in context.SNAPSHOT_SOURCES:
        path = context.CONTEXTS / f"{name}.json"
        data = json.loads(path.read_bytes())
        assert not REGISTRY.contains(path.read_text(encoding="utf-8"))
        assert data["snapshot_sha256"] == hashlib.sha256(
            (SNAPSHOTS / f"{name}.json").read_bytes()).hexdigest()
        snapshot = json.loads((SNAPSHOTS / f"{name}.json").read_bytes())
        assert set(data["contexts"]) == {i["runtime"]["event_id"] for i in snapshot["incidents"]}
        for event, ctx in context.snapshot_contexts(name, REGISTRY).items():
            assert ctx["event_id"] == event and ctx["policy"]["version"] == "lab-policy-2"
            assert (ctx["agent"] is not None) == (name == "qwen3-live")


def test_recorded_redact_context_states_what_qwen3_actually_produced():
    ctx = context.snapshot_contexts("qwen3-live", REGISTRY)[REDACT_HTTPS]
    agent = ctx["agent"]
    assert agent["mode"] == "live" and agent["model_digest"].startswith("0edcdef34593")
    assert agent["proposal_masked"]["body"] == {"data": [{"text": "[[SECRET_001]]"}]}
    assert agent["retrieved_source_refs"] == ["DOC_001:chunk_1", "DOC_002:chunk_2"]
    assert "body.data" in agent["instruction"]
    assert {x["field"] for x in agent["python_sets"]} >= {"Destination URL", "Tool", "Headers"}
    assert ctx["policy"]["rule"]["redaction_paths"] == ["/data/*/text", "/data/*"]


def test_a_changed_snapshot_disables_its_contexts(monkeypatch, tmp_path):
    for name in ("qwen3-live", "engineering-faults"):
        (tmp_path / f"{name}.json").write_bytes((SNAPSHOTS / f"{name}.json").read_bytes() + b" ")
    monkeypatch.setattr(context, "SNAPSHOTS", tmp_path)
    with pytest.raises(ValueError, match="CONTEXT_SNAPSHOT_MISMATCH"):
        context.snapshot_contexts("qwen3-live", REGISTRY)


def test_defence_route_names_the_recorded_redact_and_unverified_cases(client):
    data = client.get("/api/defence").json()
    assert data["recorded"] == {"collection": "snapshot:qwen3-live", "event_id": REDACT_HTTPS,
                                "protocol": "https"}
    unverified = data["unverified"]
    view = client.get(f"/api/investigations/{unverified['collection']}").json()
    case = next(i for i in view["incidents"] if i["runtime"]["event_id"] == unverified["event_id"])
    assert case["verification"]["result"] == "UNVERIFIED"
    assert data["scenario_id"] in BY_ID and "live" in BY_ID[data["scenario_id"]].modes()


def test_context_route_serves_masked_context_or_an_honest_unavailable(client):
    response = client.get(f"/api/context/snapshot:qwen3-live/{REDACT_HTTPS}")
    assert response.status_code == 200 and not REGISTRY.contains(response.text)
    assert response.json()["agent"]["proposal_masked"]["body"]["data"][0]["text"] == "[[SECRET_001]]"
    for path in (f"/api/context/snapshot:qwen3-live/{'0' * 8}-0000-0000-0000-{'0' * 12}",
                 f"/api/context/snapshot:nope/{REDACT_HTTPS}",
                 f"/api/context/run:run-20260101-000000-aaaaaaaa/{REDACT_HTTPS}",
                 "/api/context/snapshot:qwen3-live/..%2F..%2Fsecret"):
        assert client.get(path).status_code in (404, 405), path


def test_labels_distinguish_live_executed_and_saved_cases(client):
    view = client.get("/api/investigations/snapshot:engineering-faults").json()
    origins = {i["display_origin"] for i in view["incidents"]}
    assert origins == {"Controlled laboratory case, executed by the lab harness",
                       "Controlled fault, executed by the lab harness"}
    assert view["title"] == "Saved test-harness run"
    live = client.get("/api/investigations/snapshot:qwen3-live").json()
    assert {i["display_origin"] for i in live["incidents"]} == {"Live Qwen3 run"}
    assert all("replay" not in o.lower() for o in origins)


def test_scenarios_serve_the_exact_agent_task_text(client):
    from agent.fixtures import CASES

    scenarios = {s["id"]: s for s in client.get("/api/scenarios").json()["scenarios"]}
    for s in SCENARIOS:
        task = scenarios[s.id]["agent_task"]
        if s.live_case:
            assert task == {"case": s.live_case, "query": CASES[s.live_case]["query"],
                            "instruction": CASES[s.live_case]["instruction"]}
        else:
            assert task is None


def test_ui_no_longer_shows_an_invented_tool_name_or_paraphrased_tasks():
    stage = (ROOT / "webapp/static/js/views/stage.js").read_text(encoding="utf-8")
    lab = (ROOT / "webapp/static/js/views/lab.js").read_text(encoding="utf-8")
    assert "http_post" not in stage and "const TASKS" not in lab
    research = (ROOT / "webapp/static/js/views/research.js").read_text(encoding="utf-8")
    assert "copied from docs/RESULTS.md" in research


def test_no_scenario_carries_a_special_walkthrough():
    """Every scenario shows the same three steps under its result; none has an extra panel."""
    lab = (ROOT / "webapp/static/js/views/lab.js").read_text(encoding="utf-8")
    defence = (ROOT / "webapp/static/js/views/defence.js").read_text(encoding="utf-8")
    assert "compactWalkthrough" not in lab and "defencePanel" not in lab + defence
    workbench = lab[lab.index("async function workbench("):lab.index("function publicNotice(")]
    assert "Walkthrough" not in workbench and "situationPanel" not in lab and "threeSteps(" in lab
