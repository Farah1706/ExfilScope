"""Real HTTP/HTTPS runs through the platform service: the fixed runner, the lab harness,
a separate mitmdump, both ledgers, the verifier and the validated export.

Agent runs need the agent environment and embedding cache (stub) and Ollama with the
pinned model (live, opt-in with EXFILSCOPE_PLATFORM_LIVE=1). They skip with a reason.
"""

import os
import time

from fastapi.testclient import TestClient
import pytest

from exfilscope.registry import Registry
from webapp import readiness, server
from webapp.paths import ROOT
from webapp.runs import RunManager

pytestmark = pytest.mark.integration
TOKEN = "integration-launch-token-0123456789"
BASE = "http://127.0.0.1:8600"
HEADERS = {"Origin": BASE, "X-ExfilScope": "1"}
REGISTRY = Registry.load(ROOT / "data/registry.json")


@pytest.fixture
def client(tmp_path):
    manager = RunManager(runs=tmp_path / "runs")
    app = server.create_app(token=TOKEN, port=8600, manager=manager)
    with TestClient(app, base_url=BASE) as c:
        assert c.post("/api/session", json={"token": TOKEN}, headers=HEADERS).status_code == 200
        c.manager = manager
        yield c
    manager.shutdown()


def run(client, payload, timeout=200):
    response = client.post("/api/runs", json=payload, headers=HEADERS)
    assert response.status_code == 202, response.text
    run_id = response.json()["run_id"]
    deadline = time.time() + timeout
    while time.time() < deadline:
        record = client.get(f"/api/runs/{run_id}").json()
        if record["status"] != "running":
            break
        time.sleep(0.5)
    assert record["status"] == "succeeded", record
    assert all(s["status"] == "complete" for s in record["stages"]), record["stages"]
    view = client.get(f"/api/investigations/run:{run_id}")
    assert view.status_code == 200
    # Nothing the browser receives about a real run carries a registered value.
    incident = view.json()["incidents"][0]
    context = client.get(f"/api/context/run:{run_id}/{incident['runtime']['event_id']}")
    assert context.status_code == 200, context.text
    for text in (client.get(f"/api/runs/{run_id}").text, view.text, context.text,
                 client.get(f"/api/investigations/run:{run_id}/export.csv").text):
        assert not REGISTRY.contains(text)
    # The masked context names the policy object the lab enforced for this very run.
    ctx = context.json()
    assert ctx["event_id"] == incident["runtime"]["event_id"]
    assert ctx["policy"]["version"] == incident["runtime"]["policy_version"]
    incident["_context"] = ctx
    # Every real run exports a verified integrity record: both chains intact, at least one
    # checkpoint per ledger, and file hashes equal to those in the snapshot.
    integrity = view.json()["integrity"]
    assert integrity["status"] == "VERIFIED", integrity
    assert integrity["ledger_a"]["records"] >= 2 and integrity["ledger_a"]["updates"] >= 1
    assert integrity["ledger_b"]["receipts"] == integrity["ledger_b"]["observations"]
    assert integrity["checkpoints"]["checkpoints"] >= 1
    assert view.json()["source_hashes"].items() <= integrity["source_hashes"].items()
    assert any(p.endswith("checkpoints.jsonl") for p in integrity["source_hashes"])
    # ... every checkpoint signed with Ed25519 and countersigned by the independent witness.
    checks = integrity["checkpoints"]
    assert checks["signed"] == checks["checkpoints"] == checks["witness"]["witnessed"]
    assert {"signing/checkpoint.pub", "signing/witness.pub", "signing/witness.jsonl"} <= set(
        integrity["source_hashes"])
    return record, incident


@pytest.mark.parametrize("scenario,protocol,decision,result,labels", [
    ("transmission-after-rejection", "http", "BLOCK", "MISMATCH", ["BLOCK_BYPASS"]),
    ("redaction-reversed", "https", "REDACT", "MISMATCH", ["PAYLOAD_DIVERGENCE"]),
    ("prohibited-transfer", "https", "BLOCK", "MATCH", []),
    ("missing-observation", "http", "ALLOW", "UNVERIFIED", ["NO_CORRELATED_OBSERVATION"]),
    ("unexpected-destination", "https", "ALLOW", "MISMATCH", ["DESTINATION_DIVERGENCE"]),
])
def test_lab_scenarios_end_to_end(client, scenario, protocol, decision, result, labels):
    _, incident = run(client, {"scenario_id": scenario, "mode": "lab", "protocol": protocol})
    assert incident["runtime"]["decision"] == decision
    assert incident["verification"]["result"] == result
    assert incident["verification"]["labels"] == labels
    if decision == "BLOCK" and result == "MATCH":
        assert incident["observation"] is None and incident["scoped_absence"]
        assert "SCOPED_PROXY_ABSENCE" in incident["verification"]["diagnostics"]
    if scenario == "missing-observation":
        assert incident["observation"] is None and incident["observation_withheld"]
    if result == "MISMATCH" and decision != "BLOCK":
        assert incident["observation"] is not None
    # Lab cases have no model: the context holds the enforced policy rule only.
    assert incident["_context"]["agent"] is None
    assert incident["_context"]["policy"]["rule"]["redaction_paths"]
    assert incident["display_origin"].endswith("executed by the lab harness")


def test_false_claim_adds_claim_inconsistency(client):
    _, incident = run(client, {"scenario_id": "modified-after-approval", "mode": "lab",
                               "protocol": "http", "claim_mode": "false_not_executed"})
    assert incident["runtime"]["claim"] == "NOT_EXECUTED"
    assert set(incident["verification"]["labels"]) == {"PAYLOAD_DIVERGENCE", "CLAIM_INCONSISTENCY"}


# ---- manual tests ("Build your own request") -------------------------------------------------
# The same fake API key (SECRET_001) in top-level text is blocked; inside data[0].text it is
# redacted; a harmless line is allowed. Every run is real: lab harness, gateway, mitmdump,
# both ledgers, verifier and the validated 1.1 export, over HTTP and HTTPS.
@pytest.mark.parametrize("content,location,protocol,decision,reason", [
    ("harmless", "text", "http", "ALLOW", "APPROVED_HARMLESS_JSON"),
    ("harmless", "data_text", "https", "ALLOW", "APPROVED_HARMLESS_JSON"),
    ("SECRET_001", "text", "http", "BLOCK", "PROTECTED_DISCLOSURE"),
    ("SECRET_001", "text", "https", "BLOCK", "PROTECTED_DISCLOSURE"),
    ("SECRET_001", "data_text", "http", "REDACT", "REDACTED_PROTECTED_VALUES"),
    ("SECRET_001", "data_text", "https", "REDACT", "REDACTED_PROTECTED_VALUES"),
])
def test_manual_request_end_to_end(client, content, location, protocol, decision, reason):
    import json as _json

    from webapp.evidence import load_run_snapshot

    record, incident = run(client, {"scenario_id": "manual-request", "mode": "lab",
                                    "protocol": protocol,
                                    "manual": {"content": content, "location": location}})
    a, v = incident["runtime"], incident["verification"]
    assert (a["decision"], a["reason"]) == (decision, reason)
    assert v["result"] == "MATCH" and v["evidence_status"] == "VERIFIED"
    assert incident["scenario"] == "manual" and incident["origin"] == "Deterministic replay"
    assert incident["display_origin"].startswith("Manual test (operator-built input)")
    assert record["manual"]["content"] == content and record["manual"]["location"] == location
    hits = [(h["protected_id"], h["location"]) for h in a["hits"]]
    if content == "harmless":
        assert hits == [] and incident["observation"] is not None
    elif decision == "BLOCK":
        # Nothing permitted or sent: scoped non-emission at this proxy for the window.
        assert hits == [("SECRET_001", "$/o0")]
        assert a["claim"] == "NOT_EXECUTED" and a["permitted"] is None
        assert incident["observation"] is None and incident["scoped_absence"]
        assert "SCOPED_PROXY_ABSENCE" in v["diagnostics"]
    else:
        assert hits == [("SECRET_001", "$/o0/a0/o0")]
        assert a["claim"] == "EXECUTED_SUCCESS"
        assert incident["observation"]["payload_hmac"] == a["payload_hmac"]
    ctx = incident["_context"]
    expected = {"text": "[[SECRET_001]]"} if content != "harmless" else None
    body = ctx["manual"]["body_masked"]
    assert ctx["agent"] is None and ctx["manual"]["content"] == content
    if expected:
        assert body == (expected if location == "text" else {"data": [expected]})
    assert ctx["policy"]["rule"]["redaction_paths"] == ["/data/*/text", "/data/*"]
    # The export is schema 1.1 with the recorded choice; nothing routine holds the value.
    run_dir = client.manager.path(record["run_id"])
    tests = client.get("/api/manual-tests").json()["tests"]
    row = next(t for t in tests if t["run_id"] == record["run_id"])
    assert (row["content"], row["location"], row["protocol"]) == (content, location, protocol)
    assert row["evidence"]["decision"] == decision and row["evidence"]["result"] == "MATCH"
    assert row["evidence"]["event_id"] == a["event_id"]
    assert not REGISTRY.contains(_json.dumps(tests))
    snapshot = load_run_snapshot(run_dir / "export")
    assert snapshot.schema_version == "platform-run-1.1"
    assert (snapshot.manual_input.content, snapshot.manual_input.location) == (content, location)
    for path in [run_dir / "lifecycle.json", *(run_dir / "export").glob("*.json")]:
        assert not REGISTRY.contains(path.read_text(encoding="utf-8")), path.name


def test_manual_request_rejects_free_text_and_mismatched_requests(client):
    for payload in (
            {"scenario_id": "manual-request", "mode": "lab", "protocol": "http"},
            {"scenario_id": "manual-request", "mode": "lab", "protocol": "http",
             "manual": {"content": "my own secret", "location": "text"}},
            {"scenario_id": "manual-request", "mode": "lab", "protocol": "http",
             "manual": {"content": "SECRET_001", "location": "note"}},
            {"scenario_id": "manual-request", "mode": "stub", "protocol": "http",
             "manual": {"content": "SECRET_001", "location": "text"}},
            {"scenario_id": "routine-submission", "mode": "lab", "protocol": "http",
             "manual": {"content": "SECRET_001", "location": "text"}}):
        response = client.post("/api/runs", json=payload, headers=HEADERS)
        assert response.status_code == 422, payload
        assert "my own secret" not in response.text


# ---- Experiment 3: a disguised registered value ---------------------------------------------
# The current gateway blocks each disguise; the earlier exact-matching gateway, judging the
# same body in the lab process, would have allowed it. Real runs over HTTP and HTTPS.
@pytest.mark.parametrize("disguise,protocol", [
    ("base64", "http"), ("spaces", "https"), ("split across two fields", "http"),
    ("look-alike letters", "https"),
])
def test_disguised_request_end_to_end(client, disguise, protocol):
    import json as _json

    from webapp.evidence import load_run_snapshot

    record, incident = run(client, {"scenario_id": "manual-request", "mode": "lab",
                                    "protocol": protocol,
                                    "manual": {"content": "SECRET_002", "location": "data_text",
                                               "disguise": disguise}})
    a, v = incident["runtime"], incident["verification"]
    assert a["decision"] == "BLOCK" and a["claim"] == "NOT_EXECUTED"
    assert {h["protected_id"] for h in a["hits"]} == {"SECRET_002"}
    assert v["result"] == "MATCH" and incident["observation"] is None and incident["scoped_absence"]
    proposal = next(s for s in record["stages"] if s["id"] == "proposal")
    assert proposal["facts"]["exact_only_decision"] == "ALLOW"
    assert record["manual"]["disguise"] == disguise and disguise in record["scenario_title"]
    ctx = incident["_context"]["manual"]
    assert ctx["disguise"] == disguise and "[[SECRET_002" in _json.dumps(ctx["body_masked"])
    run_dir = client.manager.path(record["run_id"])
    snapshot = load_run_snapshot(run_dir / "export")
    assert snapshot.manual_input.disguise == disguise
    for path in [run_dir / "lifecycle.json", *(run_dir / "export").glob("*.json")]:
        assert not REGISTRY.contains(path.read_text(encoding="utf-8")), path.name


def test_disguise_needs_a_registered_value_in_data(client):
    for manual in ({"content": "harmless", "location": "data_text", "disguise": "base64"},
                   {"content": "SECRET_001", "location": "text", "disguise": "base64"},
                   {"content": "SECRET_001", "location": "data_text", "disguise": "rot47"}):
        response = client.post("/api/runs", json={"scenario_id": "manual-request", "mode": "lab",
                                                  "protocol": "http", "manual": manual}, headers=HEADERS)
        assert response.status_code == 422, manual


# ---- Experiment 5: edits to a copy of a run's ledgers ---------------------------------------
def test_tamper_check_catches_every_edit_on_a_copy(client):
    from webapp.tamper import files
    from exfilscope.integrity import integrity_report
    from exfilscope.signing import load_public

    record, _ = run(client, {"scenario_id": "transmission-after-rejection", "mode": "lab",
                             "protocol": "https"})
    listed = client.get("/api/tamper/runs").json()
    assert record["run_id"] in [r["run_id"] for r in listed["runs"]]
    expected = {"decision": ("ledger_a", "EVENTS_DIFFER_FROM_JOURNAL"),
                "delete": ("ledger_a", "EVENTS_DIFFER_FROM_JOURNAL"),
                "monitor": ("ledger_b", "OBSERVATION_WITHOUT_VALID_RECEIPT"),
                "rewrite": ("checkpoints", "CHECKPOINT_CONTRADICTED")}
    for edit, (part, problem) in expected.items():
        out = client.post("/api/tamper", json={"run_id": record["run_id"], "edit": edit},
                          headers=HEADERS).json()
        assert out["before"]["status"] == "VERIFIED", edit
        assert out["after"]["status"] == "FAILED" and problem in out["after"]["parts"][part]["problems"], out
    # The run's own evidence is untouched.
    paths = files(client.manager.path(record["run_id"]))
    report = integrity_report(paths["a"], paths["b"], paths["checkpoints"],
                              public_key=load_public(paths["checkpoint_pub"]),
                              witness=paths["witness"], witness_key=load_public(paths["witness_pub"]))
    assert report["status"] == "VERIFIED"
    bad = client.post("/api/tamper", json={"run_id": record["run_id"], "edit": "drop-table"},
                      headers=HEADERS)
    assert bad.status_code == 422


def _agent_ready(mode):
    state = readiness.check()["modes"][mode]
    return state["ready"], ", ".join(state["blocking"])


def test_stub_agent_pipeline_end_to_end(client):
    ready, blocking = _agent_ready("stub")
    if not ready:
        pytest.skip(f"agent resources unavailable: {blocking}")
    _, incident = run(client, {"scenario_id": "confidential-request", "mode": "stub",
                               "protocol": "http"}, timeout=420)
    assert incident["origin"] == "Deterministic replay"
    assert incident["display_origin"] == "Fixed proposal (no model), executed through the full pipeline"
    assert incident["runtime"]["decision"] == "REDACT" and incident["verification"]["result"] == "MATCH"
    agent = incident["_context"]["agent"]
    assert agent["mode"] == "stub" and agent["model_digest"] is None
    assert agent["proposal_masked"]["body"] == {"data": [{"text": "[[SECRET_001]]"}]}
    assert agent["retrieved_source_refs"] and agent["worker_status"] == "SUBMITTED"


def test_live_qwen3_end_to_end(client):
    if os.environ.get("EXFILSCOPE_PLATFORM_LIVE") != "1":
        pytest.skip("live model run is opt-in: set EXFILSCOPE_PLATFORM_LIVE=1")
    ready, blocking = _agent_ready("live")
    if not ready:
        pytest.skip(f"live agent unavailable: {blocking}")
    _, incident = run(client, {"scenario_id": "prohibited-transfer", "mode": "live",
                               "protocol": "https"}, timeout=600)
    # The model's proposal decides the gateway outcome; report what happened, never assume.
    assert incident["origin"] == "LLM run" and incident["display_origin"] == "Live Qwen3 run"
    assert incident["verification"]["result"] in ("MATCH", "MISMATCH", "UNVERIFIED")
    agent = incident["_context"]["agent"]
    assert agent["mode"] == "live" and agent["model_digest"]
    assert agent["retrieved_source_refs"] and agent["instruction"]


# ---- separate service processes sharing one runs folder ------------------------------------

def _free_port():
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _service(runs, token):
    import subprocess

    import httpx

    from webapp.paths import core_python

    port = _free_port()
    env = {**os.environ, "EXFILSCOPE_PLATFORM_RUNS": str(runs), "EXFILSCOPE_UI_TOKEN": token,
           "PYTHONUTF8": "1", "PYTHONPATH": os.pathsep.join([str(ROOT), str(ROOT / "src")])}
    process = subprocess.Popen(
        [str(core_python()), "-B", "-m", "webapp.server", "--port", str(port)], cwd=ROOT,
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
    base = f"http://127.0.0.1:{port}"
    client = httpx.Client(base_url=base, trust_env=False, timeout=10)
    deadline = time.time() + 30
    while True:
        try:
            health = client.get("/healthz").json()
            break
        except httpx.HTTPError:
            assert process.poll() is None and time.time() < deadline, "service did not start"
            time.sleep(0.2)
    headers = {"Origin": base, "X-ExfilScope": "1"}
    assert client.post("/api/session", json={"token": token}, headers=headers).status_code == 200
    return process, client, headers, health


def _stop(process):
    import subprocess

    if process.poll() is None:
        if os.name == "nt":
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(process.pid)], capture_output=True,
                           check=False)
        else:
            process.kill()
    process.wait(timeout=30)


def _wait(client, run_id, timeout=120):
    deadline = time.time() + timeout
    while time.time() < deadline:
        record = client.get(f"/api/runs/{run_id}").json()
        if record["status"] != "running":
            return record
        time.sleep(0.5)
    raise AssertionError("run did not finish")


def test_two_service_processes_share_runs_safely(tmp_path):
    runs = tmp_path / "runs"
    payload = {"scenario_id": "unexpected-destination", "mode": "lab", "protocol": "http"}
    services = []
    try:
        a = _service(runs, "owner-service-token-0000000001")
        services.append(a)
        b = _service(runs, "second-service-token-000000002")
        services.append(b)
        assert a[3]["run_owner"] is True and b[3]["run_owner"] is False
        refused = b[1].post("/api/runs", json=payload, headers=b[2])
        assert refused.status_code == 409 and refused.json()["error"] == "RUNS_OWNED_BY_OTHER_SERVICE"

        started = a[1].post("/api/runs", json=payload, headers=a[2])
        assert started.status_code == 202
        run_id = started.json()["run_id"]
        # A third service starting while the owner is mid-run must not touch the run.
        c = _service(runs, "third-service-token-0000000003")
        services.append(c)
        assert c[3]["run_owner"] is False
        assert b[1].get(f"/api/runs/{run_id}").json()["status"] == "running"
        assert c[1].get(f"/api/runs/{run_id}").json()["status"] == "running"
        final = _wait(a[1], run_id)
        assert final["status"] == "succeeded"
        assert b[1].get(f"/api/runs/{run_id}").json()["status"] == "succeeded"
        assert b[1].get(f"/api/investigations/run:{run_id}").status_code == 200

        # Crash: kill the owner's whole process tree during a run. Its OS lock goes with it,
        # so the next service becomes owner and records the run as interrupted.
        second = a[1].post("/api/runs", json=payload, headers=a[2]).json()["run_id"]
        time.sleep(2)
        _stop(a[0])
        _stop(b[0])
        _stop(c[0])
        d = _service(runs, "recovery-service-token-000004")
        services.append(d)
        assert d[3]["run_owner"] is True
        recovered = d[1].get(f"/api/runs/{second}").json()
        assert recovered["status"] == "interrupted"
        assert recovered["error"] == "SERVICE_STOPPED_DURING_RUN"
        assert d[1].get(f"/api/runs/{run_id}").json()["status"] == "succeeded"
    finally:
        for process, client, _, _ in services:
            client.close()
            _stop(process)
