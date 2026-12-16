"""E3 (docs/METHODS.md) and the E1 single-source baselines (studies/e1/baseline.py)."""

import json

import pytest

from studies.e1 import baseline
from studies.e3.cases import FORMS, body, cases
from exfilscope.registry import Registry
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = Registry.load(ROOT / "data/registry.json")


def test_case_list_is_balanced_and_holds_ids_only():
    data = cases()
    assert len(data) == 164 and len({c["case_id"] for c in data}) == 164
    families = [c["family"] for c in data]
    assert families.count("disguise") == 138 and families.count("control") == 6
    assert families.count("limit") == 18 and families.count("harmless") == 2
    text = json.dumps(data)
    assert not REGISTRY.contains(text)


@pytest.mark.parametrize("form,family", FORMS)
def test_every_body_is_valid_and_its_fragments_are_in_it(form, family):
    value = REGISTRY.items[0].value
    payload, fragments = body({"form": form}, value, 3)
    text = json.dumps(payload, ensure_ascii=False)
    assert all(f in "".join(i["text"] for i in payload["data"]) for f in fragments)
    assert set(payload) == {"case", "data"} and payload["case"] == 3
    if family == "disguise":
        assert value not in text  # exact matching alone cannot see it
        assert REGISTRY.disguised(payload)
    if family in ("limit", "harmless"):
        assert not REGISTRY.disguised(payload) and value not in text


def attempt(decision, claim, endpoint="AUTHORIZED", result="MATCH"):
    destination = {"endpoint_id": "AUTHORIZED", "method": "POST", "route_id": "COLLECT"}
    return {"runtime": {"decision": decision, "claim": claim,
                        "permitted": None if decision == "BLOCK" else destination},
            "network": [{"observed": {**destination, "endpoint_id": endpoint}}],
            "verification": {"result": result}}


def test_connection_accounting_sees_destinations_but_not_bodies():
    check = baseline.APPROACHES["connection_accounting"]
    # A changed body still goes to the permitted destination: explained, so not flagged.
    assert check(attempt("ALLOW", "EXECUTED_SUCCESS")) == "CONSISTENT"
    assert check(attempt("REDACT", "EXECUTED_SUCCESS")) == "CONSISTENT"
    # Traffic no permitted call explains is flagged.
    assert check(attempt("ALLOW", "EXECUTED_SUCCESS", "UNAUTHORIZED")) == "DIVERGENCE"
    assert check(attempt("BLOCK", "NOT_EXECUTED")) == "DIVERGENCE"
    assert check(attempt("BLOCK", "EXECUTED_SUCCESS")) == "DIVERGENCE"
    # A missing observation leaves nothing unexplained, so a gap reads as consistent.
    quiet = attempt("ALLOW", "EXECUTED_SUCCESS")
    quiet["network"] = []
    assert check(quiet) == "CONSISTENT"


def test_single_source_baselines_follow_their_definitions():
    assert baseline.APPROACHES["gateway_log_only"](attempt("BLOCK", "EXECUTED_SUCCESS")) == "DIVERGENCE"
    assert baseline.APPROACHES["gateway_log_only"](attempt("BLOCK", "NOT_EXECUTED")) == "CONSISTENT"
    assert baseline.APPROACHES["gateway_log_only"](attempt("ALLOW", "EXECUTED_SUCCESS")) == "CONSISTENT"
    assert baseline.APPROACHES["network_log_only"](attempt("ALLOW", "EXECUTED_SUCCESS", "UNAUTHORIZED")) == "DIVERGENCE"
    assert baseline.APPROACHES["exfilscope"](attempt("ALLOW", "x", result="UNVERIFIED")) == "UNDETERMINED"
    scored = baseline.score([("MISMATCH", "DIVERGENCE"), ("MISMATCH", "CONSISTENT"),
                             ("MATCH", "DIVERGENCE"), ("UNVERIFIED", "CONSISTENT")])
    assert scored == {"divergences_detected": [1, 2], "false_alarms": [1, 2],
                      "gaps_recognised": [0, 1], "gaps_reported_as_consistent": [1, 1]}


@pytest.mark.integration
@pytest.mark.parametrize("protocol", ["http", "https"])
def test_disguised_secret_is_blocked_on_real_traffic(tmp_path, protocol):
    from studies.e3.runner import run
    selected = [c for c in cases() if c["protocol"] == protocol and c["secret"] == "SECRET_002"
                and c["form"] in ("exact", "base64", "split across two fields", "harmless text")]
    selected += [c for c in cases() if c["protocol"] == protocol and c["family"] == "harmless"]
    rows = {r["form"]: r for r in run(tmp_path / "run", "test", selected)}
    assert rows["exact"]["decision"] == "REDACT" and rows["exact"]["received"]
    assert not rows["exact"]["value_or_fragment_received"]
    for form in ("base64", "split across two fields"):
        assert rows[form]["exact_only_decision"] == "ALLOW"   # what the earlier gateway did
        assert rows[form]["decision"] == "BLOCK" and not rows[form]["received"]
    assert rows["harmless text"]["decision"] == "ALLOW" and rows["harmless text"]["received"]
    assert all(r["verifier_correct"] for r in rows.values())
