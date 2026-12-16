"""Ledger A and Ledger B: separate writers, read-only readers and Ledger A's journal.

OS/container mounts must enforce write separation; class boundaries alone cannot.
"""

import hashlib
import json
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Generic, TypeVar

from .contracts import Contract, ObservedEvent, RuntimeEvent
from .health import CollectionHealth, request_fingerprint

Event = TypeVar("Event", bound=Contract)


class _Writer(Generic[Event]):
    kind: str
    model: type[Event]

    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        with self._connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            # Schema and ownership metadata become visible together, rather than
            # exposing an empty ledger_meta table before its INSERT commits.
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS ledger_meta (kind TEXT, version TEXT)")
            row = db.execute("SELECT kind, version FROM ledger_meta").fetchone()
            if row is None:
                db.execute("INSERT INTO ledger_meta VALUES (?, ?)", (self.kind, "1.0"))
            elif row != (self.kind, "1.0"):
                raise ValueError("WRONG_LEDGER")
            db.execute("CREATE TABLE IF NOT EXISTS events "
                       "(event_id TEXT PRIMARY KEY, trace_id TEXT, data TEXT NOT NULL)")
            db.execute("CREATE INDEX IF NOT EXISTS trace_idx ON events(trace_id)")

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=10)
        try:
            db.execute("PRAGMA synchronous=FULL")
            with db:
                yield db
        finally:
            db.close()

    def insert(self, event: Event) -> None:
        if not isinstance(event, self.model):
            raise TypeError("WRONG_EVENT_TYPE")
        with self._connect() as db:
            db.execute("INSERT INTO events VALUES (?, ?, ?)",
                       (str(event.event_id), str(event.trace_id) if event.trace_id else None,
                        event.model_dump_json()))

    def update(self, event: Event) -> None:
        if not isinstance(event, self.model):
            raise TypeError("WRONG_EVENT_TYPE")
        with self._connect() as db:
            result = db.execute("UPDATE events SET data=? WHERE event_id=?",
                                (event.model_dump_json(), str(event.event_id)))
            if result.rowcount != 1:
                raise ValueError("EVENT_NOT_FOUND")


ZERO_DIGEST = "0" * 64
# Fields the runtime may add after the decision was recorded; everything else is fixed
# from the moment of authorization (checked by exfilscope.integrity).
COMPLETION_FIELDS = frozenset({"claim", "error_category", "response_status", "completion_time",
                               "completion_monotonic"})


def journal_digest(sequence: int, event_id: str, operation: str, previous: str, data: str) -> str:
    """SHA-256 over one Ledger A journal record, linking it to the previous record."""
    return hashlib.sha256(json.dumps([sequence, event_id, operation, previous, data],
                                     separators=(",", ":"), ensure_ascii=False)
                          .encode("utf-8")).hexdigest()


class RuntimeWriter(_Writer[RuntimeEvent]):
    """Ledger A. ``events`` holds each event's latest state for the existing readers; the
    append-only, hash-chained ``journal`` keeps every version (the decision as first
    recorded and each completion update). SQLite triggers refuse edits and deletions of the
    journal and deletions of events; the chain lets a reader detect changes regardless."""

    kind = "A"
    model = RuntimeEvent

    def __init__(self, path: Path):
        super().__init__(path)
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS journal (sequence INTEGER PRIMARY KEY, "
                       "event_id TEXT NOT NULL, operation TEXT NOT NULL, data TEXT NOT NULL, "
                       "previous_digest TEXT NOT NULL, record_digest TEXT NOT NULL)")
            for name, action in (("journal_no_update", "UPDATE ON journal"),
                                 ("journal_no_delete", "DELETE ON journal"),
                                 ("events_no_delete", "DELETE ON events")):
                db.execute(f"CREATE TRIGGER IF NOT EXISTS {name} BEFORE {action} "
                           "BEGIN SELECT RAISE(ABORT, 'LEDGER_A_APPEND_ONLY'); END")

    @staticmethod
    def _journal(db: sqlite3.Connection, event_id: str, operation: str, data: str) -> None:
        row = db.execute("SELECT sequence, record_digest FROM journal "
                         "ORDER BY sequence DESC LIMIT 1").fetchone()
        sequence, previous = (row[0] + 1, row[1]) if row else (1, ZERO_DIGEST)
        db.execute("INSERT INTO journal VALUES (?, ?, ?, ?, ?, ?)",
                   (sequence, event_id, operation, data, previous,
                    journal_digest(sequence, event_id, operation, previous, data)))

    def insert(self, event: RuntimeEvent) -> None:
        if not isinstance(event, self.model):
            raise TypeError("WRONG_EVENT_TYPE")
        data, event_id = event.model_dump_json(), str(event.event_id)
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT INTO events VALUES (?, ?, ?)",
                       (event_id, str(event.trace_id) if event.trace_id else None, data))
            self._journal(db, event_id, "INSERT", data)

    def update(self, event: RuntimeEvent) -> None:
        if not isinstance(event, self.model):
            raise TypeError("WRONG_EVENT_TYPE")
        data, event_id = event.model_dump_json(), str(event.event_id)
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            result = db.execute("UPDATE events SET data=? WHERE event_id=?", (data, event_id))
            if result.rowcount != 1:
                raise ValueError("EVENT_NOT_FOUND")
            self._journal(db, event_id, "UPDATE", data)


class MonitorWriter(_Writer[ObservedEvent]):
    kind = "B"
    model = ObservedEvent

    def __init__(self, path: Path):
        super().__init__(path)
        with self._connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS collection_health "
                       "(run_id TEXT, sequence INTEGER, data TEXT NOT NULL, "
                       "PRIMARY KEY(run_id, sequence))")
            # Append-only, like Ledger A: health records never change, observations are never
            # deleted, and the only later change to an observation is its response status.
            for name, action in (("health_no_update", "UPDATE ON collection_health"),
                                 ("health_no_delete", "DELETE ON collection_health"),
                                 ("observations_no_delete", "DELETE ON events")):
                db.execute(f"CREATE TRIGGER IF NOT EXISTS {name} BEFORE {action} "
                           "BEGIN SELECT RAISE(ABORT, 'LEDGER_B_APPEND_ONLY'); END")
            db.execute("CREATE TRIGGER IF NOT EXISTS observations_response_status_only "
                       "BEFORE UPDATE ON events WHEN OLD.event_id IS NOT NEW.event_id "
                       "OR OLD.trace_id IS NOT NEW.trace_id "
                       "OR json_remove(OLD.data, '$.response_status') "
                       "IS NOT json_remove(NEW.data, '$.response_status') "
                       "BEGIN SELECT RAISE(ABORT, 'LEDGER_B_APPEND_ONLY'); END")

    @staticmethod
    def _append_health(db: sqlite3.Connection, record: CollectionHealth) -> None:
        db.execute("INSERT INTO collection_health VALUES (?, ?, ?)",
                   (str(record.run_id), record.sequence, record.model_dump_json()))

    def append_health(self, record: CollectionHealth) -> None:
        with self._connect() as db:
            self._append_health(db, record)

    def record_observation(self, event: ObservedEvent, record: CollectionHealth) -> None:
        if record.kind != "REQUEST" or record.request_event_id != event.event_id \
                or record.request_digest != request_fingerprint(event):
            raise ValueError("RECEIPT_EVENT_MISMATCH")
        with self._connect() as db:
            db.execute("INSERT INTO events VALUES (?, ?, ?)",
                       (str(event.event_id), str(event.trace_id) if event.trace_id else None,
                        event.model_dump_json()))
            self._append_health(db, record)


def read_events(path: Path, model: type[Event], kind: str) -> list[Event]:
    """Read-only URI fails if absent; never creates missing evidence databases."""
    uri = path.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=10)) as db:
        if db.execute("SELECT kind, version FROM ledger_meta").fetchone() != (kind, "1.0"):
            raise ValueError("WRONG_LEDGER")
        return [model.model_validate_json(row[0]) for row in db.execute(
            "SELECT data FROM events ORDER BY rowid")]


def read_monitor_snapshot(path: Path) -> tuple[list[ObservedEvent], list[CollectionHealth]]:
    """Single SQLite read snapshot: never mix receipts and events from different commits.

    Legacy B databases return no health and cannot qualify an absence conclusion.
    """
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True,
                                timeout=10)) as db:
        db.execute("BEGIN")
        metadata = db.execute("SELECT kind, version FROM ledger_meta").fetchone()
        if metadata is None:
            raise sqlite3.OperationalError("LEDGER_INITIALIZATION_INCOMPLETE")
        if metadata != ("B", "1.0"):
            raise ValueError("WRONG_LEDGER")
        events = [ObservedEvent.model_validate_json(row[0]) for row in db.execute(
            "SELECT data FROM events ORDER BY rowid")]
        exists = db.execute("SELECT 1 FROM sqlite_master WHERE name='collection_health'").fetchone()
        health = [CollectionHealth.model_validate_json(row[0]) for row in db.execute(
            "SELECT data FROM collection_health ORDER BY rowid")] if exists else []
        return events, health
