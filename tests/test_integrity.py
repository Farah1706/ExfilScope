"""Ledger A journal, Ledger B health chain and checkpoints: deliberate tampering is detected.

These are unit fixtures (no network); tampering is done with direct SQLite access, which is
exactly what the triggers refuse and the chains are meant to expose.
"""

import json
import sqlite3
import time
import uuid

import pytest

from exfilscope.contracts import Claim, Decision, Metadata, ObservedEvent, RuntimeEvent
from exfilscope.health import HealthSequence
from exfilscope.integrity import (Checkpointer, check_checkpoints, check_monitor_ledger,
                                  check_runtime_ledger, integrity_report)
from exfilscope.ledger import MonitorWriter, RuntimeWriter, journal_digest, read_events

META = Metadata(endpoint_id="AUTHORIZED", route_id="COLLECT", method="POST")


def runtime_event(decision=Decision.ALLOW) -> RuntimeEvent:
    return RuntimeEvent(session_id=uuid.uuid4(), proposed=META, decision=decision,
                        reason="APPROVED_HARMLESS_JSON", permitted=META, payload_hmac="a" * 64,
                        key_id="lab-key-1", decision_time=time.time(),
                        decision_monotonic=time.monotonic(), host_id="H", clock_domain_id="C")


def complete(event: RuntimeEvent) -> RuntimeEvent:
    return event.model_copy(update={"claim": Claim.EXECUTED_SUCCESS, "response_status": 200,
                                    "completion_time": time.time(),
                                    "completion_monotonic": time.monotonic()})


@pytest.fixture
def ledgers(tmp_path):
    return make_ledgers(tmp_path)


def make_ledgers(tmp_path):
    a, b = tmp_path / "a" / "runtime.sqlite", tmp_path / "b" / "network.sqlite"
    writer = RuntimeWriter(a)
    for _ in range(3):
        event = runtime_event()
        writer.insert(event)
        writer.update(complete(event))
    monitor, sequence = MonitorWriter(b), HealthSequence("b" * 64, "lab-key-1")

    def health(kind, event=None):
        record = sequence.prepare(wall=time.time(), mono=time.monotonic(), kind=kind,
                                  state="HEALTHY", event=event)
        if event is None:
            monitor.append_health(record)
        else:
            monitor.record_observation(event, record)
        sequence.committed(record)

    health("START")
    for _ in range(2):
        health("REQUEST", ObservedEvent(trace_id=uuid.uuid4(), observed=META,
                                        payload_hmac="a" * 64, key_id="lab-key-1",
                                        request_time=time.time(), request_size=10,
                                        request_monotonic=time.monotonic()))
        health("PULSE")
    return a, b, writer, health


def tamper(path, *statements):
    with sqlite3.connect(path) as db:
        for statement in statements:
            db.execute(*statement) if isinstance(statement, tuple) else db.execute(statement)


def test_untouched_ledgers_verify_and_keep_every_version(ledgers, tmp_path):
    a, b, _, _ = ledgers
    report_a = check_runtime_ledger(a)
    assert report_a["status"] == "VERIFIED" and report_a["records"] == 6
    assert report_a["updates"] == 3 and report_a["events"] == 3
    assert check_monitor_ledger(b)["status"] == "VERIFIED"
    # Readers of the events table are unchanged.
    assert len(read_events(a, RuntimeEvent, "A")) == 3


def test_triggers_refuse_edits_and_deletions(ledgers):
    a = ledgers[0]
    for statement in ("UPDATE journal SET data='x'", "DELETE FROM journal",
                      "DELETE FROM events"):
        with pytest.raises(sqlite3.DatabaseError, match="LEDGER_A_APPEND_ONLY"):
            tamper(a, statement)


def test_monitor_triggers_refuse_edits_but_allow_the_response_status(ledgers):
    b = ledgers[1]
    for statement in ("UPDATE collection_health SET data='x'", "DELETE FROM collection_health",
                      "DELETE FROM events",
                      "UPDATE events SET data=json_set(data, '$.payload_hmac', 'x')",
                      "UPDATE events SET trace_id='x'"):
        with pytest.raises(sqlite3.DatabaseError, match="LEDGER_B_APPEND_ONLY"):
            tamper(b, statement)
    tamper(b, "UPDATE events SET data=json_set(data, '$.response_status', 599) WHERE rowid=1")
    with sqlite3.connect(b) as db:
        assert db.execute("SELECT json_extract(data, '$.response_status') FROM events "
                          "WHERE rowid=1").fetchone() == (599,)


def test_edited_journal_record_breaks_the_chain(ledgers):
    a = ledgers[0]
    tamper(a, "DROP TRIGGER journal_no_update",
           "UPDATE journal SET data=replace(data, 'EXECUTED_SUCCESS', 'NOT_EXECUTED') "
           "WHERE sequence=2")
    assert "JOURNAL_CHAIN_BROKEN" in check_runtime_ledger(a)["problems"]


def test_deleted_journal_record_is_a_gap(ledgers):
    a = ledgers[0]
    tamper(a, "DROP TRIGGER journal_no_delete", "DELETE FROM journal WHERE sequence=3")
    problems = check_runtime_ledger(a)["problems"]
    assert "JOURNAL_SEQUENCE_GAP" in problems and "JOURNAL_CHAIN_BROKEN" in problems


def test_events_table_edited_outside_the_journal(ledgers):
    a = ledgers[0]
    tamper(a, "UPDATE events SET data=replace(data, '\"ALLOW\"', '\"BLOCK\"') WHERE rowid=1")
    assert check_runtime_ledger(a)["problems"] == ["EVENTS_DIFFER_FROM_JOURNAL"]


def test_decision_cannot_change_after_it_was_recorded(ledgers):
    a, _, writer, _ = ledgers
    event = runtime_event()
    writer.insert(event)
    writer.update(event.model_copy(update={"decision": Decision.REDACT}))
    assert check_runtime_ledger(a)["problems"] == ["DECISION_CHANGED_AFTER_RECORDING"]


def rebuild_journal(path):
    """A careful attacker: change a record and recompute the whole chain consistently."""
    with sqlite3.connect(path) as db:
        db.execute("DROP TRIGGER journal_no_update")
        rows = db.execute("SELECT sequence, event_id, operation, data FROM journal "
                          "ORDER BY sequence").fetchall()
        previous = "0" * 64
        for sequence, event_id, operation, data in rows:
            if sequence == 2:
                data = data.replace("EXECUTED_SUCCESS", "EXECUTED_FAILED")
                db.execute("UPDATE events SET data=? WHERE event_id=?", (data, event_id))
            digest = journal_digest(sequence, event_id, operation, previous, data)
            db.execute("UPDATE journal SET data=?, previous_digest=?, record_digest=? "
                       "WHERE sequence=?", (data, previous, digest, sequence))
            previous = digest


def test_consistent_rewrite_passes_the_chain_but_not_the_checkpoints(ledgers, tmp_path):
    a, b, _, _ = ledgers
    checkpoints = tmp_path / "checkpoints.jsonl"
    Checkpointer(a, b, checkpoints).take()
    assert check_checkpoints(checkpoints, a, b)["status"] == "VERIFIED"
    rebuild_journal(a)
    assert check_runtime_ledger(a)["status"] == "VERIFIED"  # the chain alone cannot tell
    assert check_checkpoints(checkpoints, a, b)["problems"] == ["CHECKPOINT_CONTRADICTED"]
    assert integrity_report(a, b, checkpoints)["status"] == "FAILED"


def test_monitor_record_edit_and_truncation(ledgers, tmp_path):
    a, b, _, _ = ledgers
    checkpoints = tmp_path / "checkpoints.jsonl"
    Checkpointer(a, b, checkpoints).take()
    with sqlite3.connect(b) as db:
        data = json.loads(db.execute("SELECT data FROM collection_health WHERE sequence=2")
                          .fetchone()[0])
        data["request_count"] = 5
        db.execute("DROP TRIGGER health_no_update")
        db.execute("UPDATE collection_health SET data=? WHERE sequence=2", (json.dumps(data),))
    assert "HEALTH_CHAIN_BROKEN" in check_monitor_ledger(b)["problems"]
    tamper(b, "DROP TRIGGER health_no_delete", "DELETE FROM collection_health WHERE sequence=5")
    assert "LEDGER_SHORTER_THAN_CHECKPOINT" in check_checkpoints(checkpoints, a, b)["problems"]


def test_removed_observation_leaves_an_orphan_receipt(ledgers):
    b = ledgers[1]
    tamper(b, "DROP TRIGGER observations_no_delete", "DELETE FROM events WHERE rowid=1")
    assert check_monitor_ledger(b)["problems"] == ["RECEIPT_WITHOUT_OBSERVATION"]


def test_edited_checkpoint_file_is_detected(ledgers, tmp_path):
    a, b, writer, _ = ledgers
    checkpoints = tmp_path / "checkpoints.jsonl"
    keeper = Checkpointer(a, b, checkpoints)
    keeper.take()
    writer.insert(runtime_event())
    keeper.take()
    keeper.take()  # unchanged heads are not repeated
    lines = checkpoints.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    first = json.loads(lines[0])
    first["wall_time"] += 1
    checkpoints.write_text("\n".join([json.dumps(first), lines[1]]) + "\n", encoding="utf-8")
    assert check_checkpoints(checkpoints, a, b)["problems"] == ["CHECKPOINT_CHAIN_BROKEN"]


def test_ledger_without_journal_is_reported_unchained(tmp_path, ledgers):
    legacy = tmp_path / "legacy.sqlite"
    with sqlite3.connect(legacy) as db:
        db.execute("CREATE TABLE ledger_meta (kind TEXT, version TEXT)")
        db.execute("INSERT INTO ledger_meta VALUES ('A', '1.0')")
        db.execute("CREATE TABLE events (event_id TEXT PRIMARY KEY, trace_id TEXT, data TEXT)")
    assert check_runtime_ledger(legacy)["status"] == "UNCHAINED"
    report = integrity_report(legacy, ledgers[1], None)
    assert report["status"] == "PARTIAL" and report["checkpoints"]["status"] == "ABSENT"
