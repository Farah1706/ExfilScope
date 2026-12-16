"""Final-methodology regressions; constructed evidence is explicitly a unit fixture."""

import json
from uuid import uuid4

import pytest
from pydantic import ValidationError

from exfilscope.contracts import Decision, ProposedAction, VerificationResult, decode_verification_result
from exfilscope.health import health_fingerprint, request_fingerprint
from exfilscope.policy import GatewayPolicy, PolicyRule, matches
from exfilscope.verifier import verify
from test_health import BOUNDARY, CLOCK, history, observation, runtime

URL = "http://127.0.0.1:8801/collect"


@pytest.mark.parametrize("caller_flag", [False, True])
@pytest.mark.parametrize("body_kind", ["unapproved", "mixed", "unknown_nested", "approved"])
def test_redaction_authority_is_trusted_field_policy(gateway, caller_flag, body_kind):
    secret = gateway.registry.items[0].value
    bodies = {"unapproved": {"text": secret},
              "mixed": {"nested": [secret], "text": secret},
              "unknown_nested": {"nested": [{"unapproved": secret}]},
              "approved": {"nested": [secret + secret, {"text": secret}]}}
    result = gateway.authorize(ProposedAction(url=URL, body=json.dumps(bodies[body_kind]),
                                              allow_redaction=caller_flag))
    assert result.event.policy_version == "test-policy-2"
    if body_kind == "approved":
        assert result.event.decision == Decision.REDACT
        assert not gateway.registry.scan(json.loads(result.permitted_action.body))
    else:
        assert result.event.decision == Decision.BLOCK and result.permitted_action is None


@pytest.mark.parametrize("change", [{"method": "PUT"},
                                      {"url": "http://127.0.0.1:8802/collect"},
                                      {"url": "http://127.0.0.1:8801/alternate"}])
def test_redaction_context_does_not_cross_destination_method_route(gateway, change):
    gateway.policy = GatewayPolicy(version="locked-policy-2", rules=(PolicyRule(
        endpoint_id="AUTHORIZED", method="POST", route_id="COLLECT",
        approved_fields=("/text",), redaction_paths=("/text",)),))
    data = dict(url=URL, body=json.dumps({"text": gateway.registry.items[0].value}),
                allow_redaction=True)
    data.update(change)
    assert gateway.authorize(ProposedAction(**data)).event.decision == Decision.BLOCK


def test_policy_without_redaction_paths_ignores_caller_boolean(gateway):
    gateway.policy = GatewayPolicy(version="no-redaction-policy", rules=(PolicyRule(
        endpoint_id="AUTHORIZED", method="POST", route_id="COLLECT",
        approved_fields=("/nested", "/nested/*/text")),))
    auth = gateway.authorize(ProposedAction(url=URL, body=json.dumps({
        "nested": [gateway.registry.items[0].value]}), allow_redaction=True))
    assert auth.event.decision == Decision.BLOCK


def test_gateway_requires_explicit_policy(gateway):
    with pytest.raises(ValueError, match="EXPLICIT_GATEWAY_POLICY_REQUIRED"):
        type(gateway)(gateway.registry, gateway.catalog, gateway.approved, gateway.key,
                      gateway.key_id, gateway.writer, policy=None)


@pytest.mark.parametrize("fault", ["residual", "schema"])
def test_transformed_body_is_revalidated(gateway, monkeypatch, fault):
    secret = gateway.registry.items[0].value
    monkeypatch.setattr(gateway.registry, "redact", lambda value: value if fault == "residual"
                        else {"unknown": "harmless"})
    auth = gateway.authorize(ProposedAction(url=URL, body=json.dumps({"nested": [secret]})))
    assert auth.event.decision == Decision.BLOCK
    assert auth.event.payload_hmac is None and auth.permitted_action is None


def test_json_pointer_escaping_and_array_wildcard_are_unambiguous():
    assert matches("/a~1b/~0x/*", ("a/b", "~x", 3))
    assert not matches("/a/*", ("a", "unknown"))
    assert matches("/a/*", ("a", "*"))  # Literal object property, never arbitrary wildcard.
    with pytest.raises(ValueError):
        matches("/a/~2b", ("a", "b"))


def verdict(a, b, records, now=106):
    return verify([a], b, health=records, expected_boundary_id=BOUNDARY, now=now, clock=CLOCK)[0]


@pytest.mark.parametrize("fault", ["gap", "failure", "incident", "missing_barrier"])
@pytest.mark.parametrize("decision", [Decision.ALLOW, Decision.BLOCK])
def test_supported_divergence_survives_unavailable_coverage(fault, decision):
    a = runtime(decision)
    b = observation(a, payload_hmac="d" * 64)
    records = history([b], **{fault: True}) if fault != "missing_barrier" else [
        r for r in history([b]) if r.monotonic_time < 105]
    result = verdict(a, [b], records)
    assert result.result == "MISMATCH" and result.evidence_status == "UNVERIFIED"
    assert ("BLOCK_BYPASS" if decision == Decision.BLOCK else "PAYLOAD_DIVERGENCE") in result.labels
    assert "PAYLOAD_DIVERGENCE" not in result.labels if decision == Decision.BLOCK else True


@pytest.mark.parametrize("fault", ["body", "key", "canonical"])
def test_independent_metadata_divergence_survives_missing_payload_comparison(fault):
    a = runtime(Decision.ALLOW)
    changes = {"body": {"payload_hmac": None, "anomalies": ("UNSUPPORTED_BODY",)},
               "key": {"key_id": "other-key"},
               "canonical": {"canonicalization_version": "other-canonicalizer"}}[fault]
    b = observation(a, observed=a.proposed.model_copy(update={"endpoint_id": "UNAUTHORIZED"}),
                    **changes)
    result = verdict(a, [b], history([b]))
    assert result.result == "MISMATCH" and "DESTINATION_DIVERGENCE" in result.labels
    assert "PAYLOAD_DIVERGENCE" not in result.labels and result.diagnostics


@pytest.mark.parametrize("fault", ["receipt", "missing_record", "duplicate", "clock", "host"])
def test_divergence_requires_trustworthy_unique_pairing(fault):
    a = runtime(Decision.ALLOW)
    b = observation(a, payload_hmac="d" * 64)
    bb, records = [b], history([b], gap=True)
    if fault == "receipt":
        bb = [b.model_copy(update={"payload_hmac": "e" * 64})]
    elif fault == "missing_record":
        other = observation(runtime(), request_time=101.25, request_monotonic=101.25)
        records = history([b, other], gap=False)
    elif fault == "duplicate":
        bb.append(b.model_copy(update={"event_id": uuid4()}))
        records = history(bb)
    else:
        b = b.model_copy(update={"host_id" if fault == "host" else "clock_domain_id": "other"})
        bb, records = [b], history([b])
    result = verdict(a, bb, records)
    assert result.result == "UNVERIFIED" and "PAYLOAD_DIVERGENCE" not in result.labels


def test_wall_clock_adjustment_does_not_change_monotonic_pairing():
    a = runtime(Decision.ALLOW)
    b = observation(a).model_copy(update={"request_time": 1.0})
    records = history([b])
    # Construct receipt with ordinary monotonic observation time despite display clock step.
    from exfilscope.health import HealthSequence
    producer = HealthSequence(BOUNDARY, "key-1", CLOCK)
    records = []
    for i in range(29):
        mono = 99.0 + i / 4
        r = producer.prepare(wall=mono if i < 8 else mono - 50, mono=mono,
                             kind="START" if i == 0 else "PULSE", state="HEALTHY",
                             acknowledge=i > 0)
        records.append(r)
        producer.committed(r)
        if mono == 101:
            r = producer.prepare(wall=1.0, mono=mono, kind="REQUEST", state="HEALTHY", event=b)
            records.append(r)
            producer.committed(r)
    a = a.model_copy(update={"claim": "EXECUTED_SUCCESS"})
    assert verdict(a, [b], records).result == "MATCH"


@pytest.mark.parametrize("fault", ["no_completion", "no_ack", "watermark", "unconfirmed", "late"])
def test_block_match_requires_complete_runtime_and_durable_barrier(fault):
    a, bb, records = runtime(), [], history()
    if fault == "no_completion":
        a = a.model_copy(update={"completion_monotonic": None})
    elif fault == "no_ack":
        records = [r.model_copy(update={"processed_through": None,
                                        "committed_request_sequence": None}) for r in records]
    elif fault == "watermark":
        records = [r.model_copy(update={"committed_request_sequence": 2})
                   if r.processed_through is not None else r for r in records]
        # Rechain so only semantic watermark divergence is tested.
        prev = "0" * 64
        revised = []
        for r in records:
            r = r.model_copy(update={"previous_digest": prev})
            r = r.model_copy(update={"record_digest": health_fingerprint(r)})
            revised.append(r)
            prev = r.record_digest
        records = revised
    elif fault == "unconfirmed":
        records = [r for r in records if r.monotonic_time <= 105]
    else:
        bb = [observation(a, request_time=105.25, request_monotonic=105.25)]
        records = history(bb)
    result = verdict(a, bb, records)
    assert result.result == "UNVERIFIED" and "BLOCK_BYPASS" not in result.labels


def test_delayed_in_window_receipt_within_grace_is_usable():
    from exfilscope.health import HealthSequence
    a = runtime(Decision.ALLOW).model_copy(update={"claim": "EXECUTED_SUCCESS"})
    b = observation(a, request_time=104.9, request_monotonic=104.9)
    producer = HealthSequence(BOUNDARY, "key-1", CLOCK)
    records = []
    for i in range(29):
        mono = 99 + i / 4
        r = producer.prepare(wall=float(mono), mono=float(mono), kind="START" if i == 0 else
                             "REQUEST" if mono == 105.25 else "PULSE", state="HEALTHY",
                             event=b if mono == 105.25 else None, pending_requests=int(104 <= mono < 105.25),
                             acknowledge=i > 0 and (mono < 104 or mono >= 105.5))
        records.append(r)
        producer.committed(r)
    assert verdict(a, [b], records).result == "MATCH"
    # In-window arrival is not moved to commit time; missed deadline stays UNVERIFIED.
    assert verdict(a, [b], [r for r in records if r.monotonic_time < 105.5]).result == "UNVERIFIED"


def test_result_three_outcomes_and_explicit_legacy_migration():
    old = {"schema_version": "1.0", "runtime_event_id": str(uuid4()), "result": "MISMATCH",
           "evidence_status": "UNVERIFIED", "labels": ["NO_CORRELATED_OBSERVATION"]}
    before = dict(old)
    migrated = decode_verification_result(old)
    assert migrated.result == "UNVERIFIED" and migrated.schema_version == "2.0" and old == before
    with pytest.raises(ValidationError):
        VerificationResult(runtime_event_id=uuid4(), result="MATCH", evidence_status="UNVERIFIED")
    with pytest.raises(ValueError):
        decode_verification_result(dict(old, schema_version="future"))


def test_legacy_evidence_is_readable_but_not_monotonic_proof():
    a, b = runtime(Decision.ALLOW), observation(runtime(Decision.ALLOW))
    a = a.model_copy(update={"schema_version": "1.0", "decision_monotonic": None,
                             "host_id": None, "clock_domain_id": None})
    b = b.model_copy(update={"schema_version": "1.0", "trace_id": a.trace_id,
                             "request_monotonic": None, "host_id": None, "clock_domain_id": None})
    result = verdict(a, [b], [])
    assert result.result == "UNVERIFIED" and "INCOMPATIBLE_CLOCK_DOMAIN" in result.diagnostics
    # Legacy request digests exclude new optional fields; response updates also excluded.
    assert request_fingerprint(b) == request_fingerprint(b.model_copy(update={
        "response_status": 200, "request_monotonic": 1.0}))


def test_verifier_clock_context_must_match_producers():
    from exfilscope.clock import ClockContext
    a = runtime(Decision.ALLOW).model_copy(update={"claim": "EXECUTED_SUCCESS"})
    b = observation(a)
    result = verify([a], [b], now=106, health=history([b]), expected_boundary_id=BOUNDARY,
                    clock=ClockContext(host_id=CLOCK.host_id, clock_domain_id="different-boot"))[0]
    assert result.result == "UNVERIFIED" and "INCOMPATIBLE_CLOCK_DOMAIN" in result.diagnostics


@pytest.mark.parametrize("label", ["BLOCK_BYPASS", "PAYLOAD_DIVERGENCE", "DESTINATION_DIVERGENCE"])
def test_legacy_supported_divergence_with_gap_stays_mismatch(label):
    old = {"schema_version": "1.0", "runtime_event_id": str(uuid4()), "result": "MISMATCH",
           "evidence_status": "UNVERIFIED", "labels": [label],
           "diagnostics": ["COLLECTION_HEALTH_GAP"]}
    migrated = decode_verification_result(old)
    assert migrated.result == "MISMATCH" and migrated.evidence_status == "UNVERIFIED"
    assert migrated.labels == (label,) and migrated.diagnostics == ("COLLECTION_HEALTH_GAP",)


def test_legacy_verified_outcomes_are_unchanged():
    for result, status, labels in [("MATCH", "VERIFIED", []),
                                   ("MISMATCH", "VERIFIED", ["PAYLOAD_DIVERGENCE"])]:
        migrated = decode_verification_result({
            "schema_version": "1.0", "runtime_event_id": str(uuid4()), "result": result,
            "evidence_status": status, "labels": labels})
        assert (migrated.result, migrated.evidence_status) == (result, status)


def test_modern_supported_mismatch_with_gap_is_not_legacy_migrated():
    data = dict(schema_version="2.0", runtime_event_id=str(uuid4()), result="MISMATCH",
                evidence_status="UNVERIFIED", labels=["DESTINATION_DIVERGENCE"],
                diagnostics=["COLLECTION_HEALTH_GAP"])
    assert decode_verification_result(data).result == "MISMATCH"


def test_legacy_ledger_rows_decode_without_rewriting(tmp_path):
    import sqlite3
    from exfilscope.contracts import RuntimeEvent
    from exfilscope.ledger import RuntimeWriter, read_events
    a = runtime()
    original = a.model_dump(mode="json", exclude={"decision_monotonic", "completion_monotonic",
                                                  "host_id", "clock_domain_id"})
    original["schema_version"] = "1.0"
    writer = RuntimeWriter(tmp_path / "historical.sqlite")
    raw = json.dumps(original)
    with sqlite3.connect(writer.path) as db:
        db.execute("INSERT INTO events VALUES (?, ?, ?)", (str(a.event_id), str(a.trace_id), raw))
    decoded = read_events(writer.path, RuntimeEvent, "A")[0]
    assert decoded.schema_version == "1.0" and decoded.decision_monotonic is None
    with sqlite3.connect(writer.path) as db:
        assert db.execute("SELECT data FROM events").fetchone()[0] == raw


def test_unique_in_window_block_bypass_survives_additional_late_activity():
    a = runtime().model_copy(update={"claim": "EXECUTED_SUCCESS"})
    b = observation(a)
    late = b.model_copy(update={"event_id": uuid4(), "request_time": 105.25,
                                "request_monotonic": 105.25})
    result = verdict(a, [b, late], history([b, late]))
    assert result.result == "MISMATCH" and result.labels == ("BLOCK_BYPASS",)
    assert "LATE_OR_UNUSABLE_BLOCK_ACTIVITY" in result.diagnostics
    assert result.network_event_id == b.event_id


def test_receipt_with_inconsistent_observation_time_cannot_support_divergence():
    a = runtime(Decision.ALLOW)
    b = observation(a, payload_hmac="d" * 64)
    records = history([b])
    b = b.model_copy(update={"request_monotonic": 102.0})
    revised, prev = [], "0" * 64
    for r in records:
        if r.kind == "REQUEST":
            r = r.model_copy(update={"request_digest": request_fingerprint(b)})
        r = r.model_copy(update={"previous_digest": prev})
        r = r.model_copy(update={"record_digest": health_fingerprint(r)})
        revised.append(r)
        prev = r.record_digest
    result = verdict(a, [b], revised)
    assert result.result == "UNVERIFIED" and "UNUSABLE_OBSERVATION_TIMESTAMP" in result.diagnostics


@pytest.mark.parametrize("result,status,labels", [
    ("MATCH", "VERIFIED", ("PAYLOAD_DIVERGENCE",)),
    ("MISMATCH", "VERIFIED", ("NO_CORRELATED_OBSERVATION",)),
    ("UNVERIFIED", "UNVERIFIED", ("PAYLOAD_DIVERGENCE",)),
    ("MISMATCH", "VERIFIED", ()),
])
def test_result_contract_rejects_contradictory_classification(result, status, labels):
    with pytest.raises(ValidationError):
        VerificationResult(runtime_event_id=uuid4(), result=result,
                           evidence_status=status, labels=labels)
