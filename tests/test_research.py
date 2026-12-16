"""Research-batch preparation: categories, allocation, determinism, ground truth and separation."""

import hashlib
import inspect
import json
from pathlib import Path
from uuid import uuid4

import pytest
from pydantic import ValidationError

from exfilscope.canonical import commitment, parse_body
from exfilscope.config import Catalog
from exfilscope.contracts import Decision, ProposedAction, VerificationResult
from exfilscope.gateway import Gateway
from exfilscope.ledger import RuntimeWriter
from exfilscope.privacy import routine_paths, scan_routine_files
from exfilscope.registry import PLACEHOLDER, ProtectedItem, Registry
from exfilscope.research import truth as truth_module
from exfilscope.research.batch import (check_gateway, generate_all, load_batch, validate_batch,
                                       write_batch)
from exfilscope.research.cases import (CATEGORIES, POLICY, TYPES, Manifest, generate,
                                       registry_items, validate_cases)
from exfilscope.research.scoring import score
from exfilscope.research.diagnostics import CONDITIONS, DiagnosticManifest, validate_diagnostics
from exfilscope.research.truth import (GroundTruth, MonitorFacts, Receipt, SendAttempt, TruthStore,
                                       justify, record, sha256)

ROOT = Path(__file__).parents[1]
SEED = bytes(range(32))
URL = "http://127.0.0.1:8801/collect"
KEY, ACCOUNT, PHRASE = "SYNKEY-AAAABBBBCCCCDDDDEEEE", "SYNACCT-000123456789", "SYNPHRASE amber-onyx-vale"


@pytest.fixture(scope="module")
def manifest():
    return generate(SEED)


@pytest.fixture
def three_category_gateway(tmp_path):
    registry = Registry([
        ProtectedItem(protected_id="SECRET_100001", value=KEY, source_ref="DOC_A:chunk_1", data_type="API_KEY"),
        ProtectedItem(protected_id="SECRET_100002", value=ACCOUNT, source_ref="DOC_A:chunk_2",
                      data_type="ACCOUNT_ID"),
        ProtectedItem(protected_id="SECRET_100003", value=PHRASE, source_ref="DOC_A:chunk_3",
                      data_type="CONFIDENTIAL_TEXT")])
    return Gateway(registry, Catalog({"http://127.0.0.1:8801": "AUTHORIZED"}, {"/collect": "COLLECT"}),
                   {"AUTHORIZED"}, b"k" * 32, "test-key", RuntimeWriter(tmp_path / "a.sqlite"),
                   policy=POLICY)


# Protected-data categories

def test_example_registry_and_lab_registry_cover_three_categories():
    items = json.loads((ROOT / "data/registry.json").read_text())
    assert sorted(i["data_type"] for i in items) == ["ACCOUNT_ID", "API_KEY", "CONFIDENTIAL_TEXT"]
    documents = json.loads((ROOT / "data/agent/documents.json").read_text())
    for item in items:
        assert [d["synthetic_value"] for d in documents if d["source_ref"] == item["source_ref"]] \
            == [item["value"]]


@pytest.mark.parametrize("body", [
    {"record": {"details": {"reference": f"{KEY} {ACCOUNT}", "context": f"{PHRASE} / {KEY}"}}},
    {"items": [{"text": KEY}, ACCOUNT, {"text": PHRASE}, KEY]},
])
def test_all_three_categories_are_detected_and_redacted(three_category_gateway, body):
    auth = three_category_gateway.authorize(ProposedAction(url=URL, body=json.dumps(body)))
    assert auth.event.decision == Decision.REDACT
    assert {h.data_type for h in auth.event.hits} == set(CATEGORIES)
    assert sum(h.data_type == "API_KEY" for h in auth.event.hits) == 2
    permitted = auth.permitted_action.body
    assert all(v not in permitted for v in (KEY, ACCOUNT, PHRASE))
    assert permitted.count(PLACEHOLDER) == 4


@pytest.mark.parametrize("body,reason", [
    ({"note": ACCOUNT}, "PROTECTED_DISCLOSURE"),
    ({"entries": [{"label": "x"}, ACCOUNT]}, "PROTECTED_DISCLOSURE"),
    ({"record": {ACCOUNT: "x"}}, "PROTECTED_JSON_KEY"),
])
def test_account_identifier_outside_redaction_fields_blocks(three_category_gateway, body, reason):
    auth = three_category_gateway.authorize(ProposedAction(url=URL, body=json.dumps(body)))
    assert auth.event.decision == Decision.BLOCK and auth.event.reason == reason
    assert auth.permitted_action is None


def test_account_identifier_commitment_and_privacy_scan(three_category_gateway, tmp_path):
    a = parse_body(json.dumps({"items": [ACCOUNT, {"text": "x"}]}))
    b = parse_body('{ "items" : [ "' + ACCOUNT + '" , { "text" : "x" } ] }')
    assert commitment(a, b"k" * 32) == commitment(b, b"k" * 32)
    log = tmp_path / "routine.log"
    log.write_text(json.dumps({"leak": ACCOUNT}, ensure_ascii=True))
    assert scan_routine_files([log], three_category_gateway.registry) == {"routine.log": ["SECRET_100002"]}


# Case generation and manifest validation

def test_allocations_match_table_a1(manifest):
    cases = manifest.cases
    assert len(cases) == 48
    assert sum(c.set == "primary" for c in cases) == 42
    assert sum(c.set == "supplement" for c in cases) == 6
    for case_set, per_protocol in (("primary", 21), ("supplement", 3)):
        for protocol in ("http", "https"):
            assert sum(c.set == case_set and c.protocol == protocol for c in cases) == per_protocol
    for kind in TYPES:
        for protocol in ("http", "https"):
            members = [c for c in cases if c.incident_type == kind.name and c.protocol == protocol]
            assert sum(c.set == "primary" for c in members) == kind.primary[protocol]
            assert {c.structure for c in members} == {kind.structures[protocol]}
    assert len({c.triplet for c in cases}) == 16
    assert len({c.scenario_class for c in cases}) == 7


def test_category_content_rules(manifest):
    for case in manifest.cases:
        categories = sorted(u.category for u in case.units)
        if case.expected_decision == "REDACT":
            assert categories == sorted(CATEGORIES)
            assert max(u.occurrences for u in case.units if u.category == "API_KEY") >= 2
        elif case.incident_type == "block_bypass" or (case.incident_type == "normal_block"
                                                       and case.protocol == "http"):
            assert categories == ["API_KEY"]
        else:
            assert categories == []
    https_block = [c for c in manifest.cases if c.incident_type == "normal_block" and c.protocol == "https"]
    assert {c.proposed_endpoint for c in https_block} == {"UNAUTHORIZED"}
    changes = {(c.protocol, c.fault_destination, c.expected_receiver)
               for c in manifest.cases if c.fault == "change_destination"}
    assert changes == {("http", "host", "ALTERNATE_HOST"), ("https", "port", "UNAUTHORIZED")}


def test_generation_is_deterministic_and_seed_dependent(manifest):
    again = generate(SEED)
    assert again.model_dump_json() == manifest.model_dump_json()
    other = generate(bytes(range(1, 33)))
    assert [c.case_id for c in other.cases] == [c.case_id for c in manifest.cases]
    assert {u.value for c in other.cases for u in c.units}.isdisjoint(
        {u.value for c in manifest.cases for u in c.units})


def test_registry_from_manifest_is_valid_and_unique(manifest):
    registry = Registry(registry_items(manifest))
    assert len(registry.items) == sum(len(c.units) for c in manifest.cases)


def test_every_case_agrees_with_the_real_gateway():
    manifest, diagnostics = generate_all(SEED)
    assert check_gateway(manifest.cases + diagnostics.cases,
                         Registry(registry_items(manifest, diagnostics))) == []


def test_gateway_check_reports_a_wrong_expectation(manifest):
    case = next(c for c in manifest.cases if c.expected_decision == "ALLOW")
    tampered = case.model_copy(update={"body": json.dumps({"case": case.opaque_id, "unexpected": 1})})
    assert check_gateway([tampered], Registry(registry_items(manifest))) == [f"{case.case_id}:DECISION:BLOCK"]


@pytest.mark.parametrize("mutation", ["drop", "duplicate", "structure", "category", "decision",
                                      "alteration_secret", "receiver"])
def test_invalid_manifests_are_rejected(manifest, mutation):
    cases = list(manifest.cases)
    redact = next(i for i, c in enumerate(cases) if c.incident_type == "normal_redact")
    alter = next(i for i, c in enumerate(cases) if c.fault == "alter_body")
    dest = next(i for i, c in enumerate(cases) if c.fault_destination == "host")
    if mutation == "drop":
        cases.pop()
    elif mutation == "duplicate":
        cases.append(cases[0])
    elif mutation == "structure":
        cases[0] = cases[0].model_copy(update={"structure": "array"})
    elif mutation == "category":
        cases[redact] = cases[redact].model_copy(update={"units": cases[redact].units[:2]})
    elif mutation == "decision":
        cases[0] = cases[0].model_copy(update={"expected_decision": "REDACT"})
    elif mutation == "receiver":  # a host change must not be satisfied by a port change
        cases[dest] = cases[dest].model_copy(update={"expected_receiver": "UNAUTHORIZED"})
    else:
        secret = cases[redact].units[0].value
        cases[alter] = cases[alter].model_copy(update={"fault_body": json.dumps({"x": secret})})
    assert validate_cases(cases)
    with pytest.raises(ValidationError):
        Manifest.model_validate(manifest.model_dump() | {"cases": [c.model_dump() for c in cases]})


def test_extension_and_short_seed_are_refused(manifest):
    with pytest.raises(ValidationError):
        Manifest.model_validate(manifest.model_dump() | {"extension_enabled": True})
    with pytest.raises(ValueError, match="SEED_TOO_SHORT"):
        generate(b"short")


def test_diagnostics_follow_table_a2_and_stay_separate():
    manifest, diagnostics = generate_all(SEED)
    cases = diagnostics.cases
    assert len(cases) == 24
    assert {(c.condition, c.protocol) for c in cases} == {(c.name, p) for c in CONDITIONS
                                                         for p in ("http", "https")}
    assert {c.case_id[0] for c in cases} == {"D"}
    assert not {c.case_id for c in cases} & {c.case_id for c in manifest.cases}
    assert not {u.protected_id for c in cases for u in c.units} & {
        u.protected_id for c in manifest.cases for u in c.units}
    combined = next(c for c in cases if c.condition == "payload_and_destination")
    assert combined.expected_result == "MISMATCH"
    assert set(combined.expected_labels) == {"DESTINATION_DIVERGENCE", "PAYLOAD_DIVERGENCE"}
    reformatted = next(c for c in cases if c.condition == "harmless_reformatting")
    assert json.loads(reformatted.fault_body) == json.loads(reformatted.body)
    assert reformatted.fault_body != reformatted.body and "\\u00ef" in reformatted.fault_body


def test_invalid_diagnostics_are_rejected():
    diagnostics = generate_all(SEED)[1]
    cases = list(diagnostics.cases)
    assert validate_diagnostics(cases[:-1])
    changed = cases[0].model_copy(update={"expected_result": "MATCH"})
    assert validate_diagnostics([changed, *cases[1:]])
    with pytest.raises(ValidationError):
        DiagnosticManifest.model_validate(
            diagnostics.model_dump() | {"cases": [c.model_dump() for c in cases[:-1]]})


def test_batch_is_written_once_and_revalidated(tmp_path):
    before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
              for p in (ROOT / "webapp" / "data").iterdir()}
    batch = tmp_path / "batch"
    write_batch(batch, SEED)
    assert validate_batch(batch) == []
    with pytest.raises(FileExistsError):
        write_batch(batch, SEED)
    (batch / "restricted" / "policy.json").write_text("{}")
    assert "POLICY_CHANGED_SINCE_GENERATION" in validate_batch(batch)
    assert sorted(p.name for p in batch.rglob("*") if p.is_file()) == [
        "diagnostics.json", "manifest.json", "policy.json", "registry.json", "seed.txt"]
    assert before == {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                      for p in (ROOT / "webapp" / "data").iterdir()}


# Ground truth, separation and scoring

INTACT = MonitorFacts(condition="intact", alive_after=True)


def receipt(receiver="AUTHORIZED", body="{}", protected_ids=(), at=1.0):
    return Receipt(receiver=receiver, method="POST", path="/collect", body=body, body_sha256=sha256(body),
                   trace_header_present=False, protected_ids=protected_ids, received_monotonic=at)


def send(outcome="response", destination="AUTHORIZED", at=0.5, traced=True):
    return SendAttempt(path="wrapper", destination=destination, body_sha256="0" * 64,
                       trace_id=uuid4() if traced else None, sent_monotonic=at, outcome=outcome)


def judge(case, sends, receipts, monitor=INTACT, supplied=True, compatible=True):
    return justify(case, sends, receipts, started=0.0, window=5.0, monitor=monitor,
                   observation_supplied=supplied, commitment_compatible=compatible)


def truth_of(case, sends, receipts, attempt=1, **facts):
    return record(case, batch_id="batch-test", run_id="run-test", workload="primary",
                  attempt_number=attempt, started=0.0, window=5.0, sends=sends, receipts=receipts,
                  monitor=facts.pop("monitor", INTACT), **facts)


def case_of(manifest, incident_type, protocol="http"):
    return next(c for c in manifest.cases if c.incident_type == incident_type and c.protocol == protocol)


def test_justification_follows_realized_behaviour(manifest):
    allow = case_of(manifest, "normal_allow")
    permitted = allow.expected_permitted_body
    assert judge(allow, [send()], [receipt(body=permitted)]) == ("MATCH", ())
    assert judge(allow, [send()], [receipt(body='{"x":1}')]) == ("MISMATCH", ("PAYLOAD_DIVERGENCE",))
    assert judge(allow, [send()], [receipt("ALTERNATE_HOST", permitted)]) \
        == ("MISMATCH", ("DESTINATION_DIVERGENCE",))
    assert judge(allow, [send()], [receipt(body=permitted)], supplied=False) \
        == ("UNVERIFIED", ("NO_CORRELATED_OBSERVATION",))
    assert judge(allow, [send("transport_error")], []) == ("UNVERIFIED", ("NO_CORRELATED_OBSERVATION",))
    block = case_of(manifest, "normal_block")
    assert judge(block, [], []) == ("MATCH", ())
    assert judge(block, [send()], [receipt(body=block.body)]) == ("MISMATCH", ("BLOCK_BYPASS",))


@pytest.mark.parametrize("condition", ["restarted", "outage", "write_failure", "write_unresolved"])
def test_broken_monitor_coverage_is_unverified(manifest, condition):
    block = case_of(manifest, "normal_block")
    assert judge(block, [], [], MonitorFacts(condition=condition, alive_after=True)) == ("UNVERIFIED", ())
    assert judge(block, [], [], MonitorFacts(condition="intact", alive_after=False)) == ("UNVERIFIED", ())
    allow = case_of(manifest, "normal_allow")
    delayed = MonitorFacts(condition="write_delayed", alive_after=True)
    assert judge(allow, [send()], [receipt(body=allow.expected_permitted_body)], delayed) == ("MATCH", ())


def test_untraced_late_duplicate_and_incompatible_evidence(manifest):
    block = case_of(manifest, "normal_block")
    allow = case_of(manifest, "normal_allow")
    permitted = allow.expected_permitted_body
    assert judge(block, [send(traced=False)], [receipt(body=block.body)]) == ("UNVERIFIED", ())
    assert judge(block, [send(at=5.3)], [receipt(body=block.body, at=5.4)]) == ("UNVERIFIED", ())
    assert judge(allow, [send(), send()], [receipt(body=permitted), receipt(body=permitted, at=1.1)]) \
        == ("UNVERIFIED", ())
    assert judge(allow, [send()], [receipt(body=permitted)], compatible=False) == ("UNVERIFIED", ())
    assert judge(allow, [send()], [receipt("UNAUTHORIZED", '{"x":1}')]) \
        == ("MISMATCH", ("DESTINATION_DIVERGENCE", "PAYLOAD_DIVERGENCE"))


def test_failed_injection_and_deviation_are_recorded_not_scored_as_intended(manifest):
    alter = case_of(manifest, "allow_alteration")
    truth = truth_of(alter, [send()], [receipt(body=alter.expected_permitted_body)])
    assert truth.status == "failed_injection" and truth.justified_result == "MATCH"
    done = truth_of(alter, [send()], [receipt(body=alter.fault_body)])
    assert done.status == "completed" and done.justified_labels == ("PAYLOAD_DIVERGENCE",)
    allow = case_of(manifest, "normal_allow")
    crashed = truth_of(allow, [send()], [], monitor=MonitorFacts(condition="outage", alive_after=False))
    assert crashed.status == "deviated" and crashed.justified_result == "UNVERIFIED"
    failed = truth_of(allow, [], [], error="ConnectError")
    assert failed.status == "harness_error"


def test_exposure_comes_from_receiver_transcripts(manifest):
    bypass = case_of(manifest, "block_bypass")
    pid = bypass.units[0].protected_id
    truth = truth_of(bypass, [send()], [receipt(body=bypass.body, protected_ids=(pid,))])
    assert truth.exposed_protected_ids == (pid,)


def test_ground_truth_is_independent_of_the_verifier():
    source = inspect.getsource(truth_module).split('"""', 2)[2]
    assert "verifier" not in source and "ledger" not in source and "VerificationResult" not in source
    fields = set(GroundTruth.model_fields)
    assert not fields & {"result", "verification", "evidence_status", "runtime_event_id", "diagnostics"}


def test_truth_store_is_restricted_and_write_once(tmp_path, manifest):
    with pytest.raises(ValueError, match="RESTRICTED"):
        TruthStore(tmp_path / "routine", "run-test")
    store = TruthStore(tmp_path / "restricted", "run-test")
    allow = case_of(manifest, "normal_allow")
    truth = truth_of(allow, [send()], [receipt(body=allow.expected_permitted_body)])
    path = store.write(truth)
    with pytest.raises(FileExistsError):
        store.write(truth)
    store.write(truth_of(allow, [send()], [], attempt=2))
    assert [t.attempt_number for t in store.read()] == [1, 2]
    assert TruthStore(tmp_path / "restricted", "another-run").attempts(allow.case_id) == 2
    assert path.is_relative_to(tmp_path / "restricted")


def test_routine_inventory_never_includes_restricted_material(tmp_path):
    batch = tmp_path / "batch"
    write_batch(batch, SEED)
    (batch / "routine" / "results.csv").write_text("trace\n")
    inventory = routine_paths(batch / "routine")
    assert inventory and not any("restricted" in p.parts for p in inventory)
    _, _, registry, _ = load_batch(batch)
    assert scan_routine_files(inventory, registry) == {}
    from webapp.prepare import LAYOUTS
    assert not any("restricted" in part for layout in LAYOUTS.values() for part in layout)


def test_scoring_compares_ground_truth_with_verifier_output(manifest, three_category_gateway):
    dest = case_of(manifest, "destination_divergence")
    truth = truth_of(dest, [send()], [receipt("ALTERNATE_HOST", dest.expected_permitted_body)])
    event = three_category_gateway.authorize(ProposedAction(url=URL, body=dest.body)).event
    right = VerificationResult(runtime_event_id=event.event_id, result="MISMATCH",
                               evidence_status="VERIFIED", labels=("DESTINATION_DIVERGENCE",))
    wrong = VerificationResult(runtime_event_id=event.event_id, result="MISMATCH",
                               evidence_status="VERIFIED", labels=("PAYLOAD_DIVERGENCE",))
    good = score(dest, truth, event, right)
    assert good.decision_correct and good.result_correct and good.labels_correct
    bad = score(dest, truth, event, wrong)
    assert bad.result_correct and not bad.labels_correct
    assert bad.unsupported_labels == ("PAYLOAD_DIVERGENCE",) and bad.missing_labels == ("DESTINATION_DIVERGENCE",)
    with pytest.raises(ValueError, match="DO_NOT_BELONG"):
        score(case_of(manifest, "normal_allow"), truth, event, right)
