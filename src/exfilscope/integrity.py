"""Evidence integrity: Ledger A journal chain, Ledger B health chain and external checkpoints.

Everything here is read-only towards the ledgers and reports digests, counts and codes only,
never bodies or protected values. What the checks establish, and what they do not:

* A hash chain detects a missing, reordered or edited record in the chained history.
* A writer that rewrites its *whole* ledger can rebuild a consistent chain. Checkpoints
  close part of that gap: a process other than Ledger B's writer (the lab harness; only the
  mitmdump monitor writes Ledger B) records each chain head as the run proceeds, so a later
  rewrite of any checkpointed prefix no longer agrees with the checkpoint file. Outside
  Docker, file permissions do not stop the monitor from also editing that file; only the
  container mounts enforce separate writers. Ledger A's gateway runs inside the harness, so
  its checkpoints are not independent custody.
* Signed checkpoints (``signing.py``) add a second barrier: each checkpoint carries an
  Ed25519 signature, so a party that controls the ledger and the checkpoint file still needs
  the checkpoint key to produce an accepted replacement. A witness with its own key keeps
  countersigned copies of the checkpoint digests in a separate file, so a rewritten,
  truncated or replaced checkpoint file disagrees with it.
* Nothing here stops a rewrite that happens before the first checkpoint, or a party that
  holds the ledgers, both files and both private keys together. That needs write-once
  storage or an external timestamp.
"""

import hashlib
import json
import os
import sqlite3
import threading
import time
from collections import defaultdict
from contextlib import closing
from pathlib import Path

from . import signing
from .contracts import RuntimeEvent
from .health import ZERO_DIGEST, health_fingerprint, request_fingerprint
from .ledger import COMPLETION_FIELDS, journal_digest, read_monitor_snapshot

SCHEMA = "integrity-1.0"
CHECKPOINT_SCHEMA = "checkpoint-1.0"
SIGNED_CHECKPOINT_SCHEMA = "checkpoint-1.1"


def _read_only(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=10)


def _has_table(db: sqlite3.Connection, name: str) -> bool:
    return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                      (name,)).fetchone() is not None


# ---------------------------------------------------------------- Ledger A journal

def runtime_journal(path: Path) -> tuple[list[tuple], dict[str, str]]:
    """(journal rows, latest event data by ID) from one read snapshot of Ledger A."""
    with closing(_read_only(path)) as db:
        db.execute("BEGIN")
        if db.execute("SELECT kind, version FROM ledger_meta").fetchone() != ("A", "1.0"):
            raise ValueError("WRONG_LEDGER")
        events = dict(db.execute("SELECT event_id, data FROM events"))
        rows = db.execute("SELECT sequence, event_id, operation, data, previous_digest, "
                          "record_digest FROM journal ORDER BY sequence").fetchall() \
            if _has_table(db, "journal") else None
    return rows, events


def check_runtime_ledger(path: Path) -> dict:
    rows, events = runtime_journal(path)
    if rows is None:
        return {"status": "UNCHAINED", "records": 0, "events": len(events), "updates": 0,
                "head": None, "problems": ["LEDGER_A_HAS_NO_JOURNAL"]}
    problems, previous, latest, first = [], ZERO_DIGEST, {}, {}
    for expected, (sequence, event_id, operation, data, prev, record) in enumerate(rows, 1):
        if sequence != expected:
            problems.append("JOURNAL_SEQUENCE_GAP")
        if prev != previous or record != journal_digest(sequence, event_id, operation, prev, data):
            problems.append("JOURNAL_CHAIN_BROKEN")
        if operation == "INSERT":
            if event_id in latest:
                problems.append("JOURNAL_DUPLICATE_INSERT")
            first[event_id] = data
        elif operation == "UPDATE":
            if event_id not in latest:
                problems.append("JOURNAL_UPDATE_WITHOUT_INSERT")
            else:
                try:
                    before = RuntimeEvent.model_validate_json(first[event_id]).model_dump(mode="json")
                    after = RuntimeEvent.model_validate_json(data).model_dump(mode="json")
                except ValueError:
                    problems.append("JOURNAL_RECORD_INVALID")
                else:
                    if any(before[k] != after[k] for k in before if k not in COMPLETION_FIELDS):
                        problems.append("DECISION_CHANGED_AFTER_RECORDING")
        else:
            problems.append("JOURNAL_OPERATION_INVALID")
        latest[event_id] = data
        previous = record
    if latest != events:
        problems.append("EVENTS_DIFFER_FROM_JOURNAL")
    return {"status": "FAILED" if problems else "VERIFIED", "records": len(rows),
            "events": len(events), "updates": sum(r[2] == "UPDATE" for r in rows),
            "head": previous if rows else None, "problems": sorted(set(problems))}


# ---------------------------------------------------------------- Ledger B health chain

def check_monitor_ledger(path: Path) -> dict:
    events, health = read_monitor_snapshot(path)
    if not health:
        return {"status": "UNCHAINED", "records": 0, "monitor_runs": 0, "observations": len(events),
                "receipts": 0, "heads": {}, "problems": ["LEDGER_B_HAS_NO_HEALTH_CHAIN"]}
    problems, runs = [], defaultdict(list)
    for record in health:
        runs[str(record.run_id)].append(record)
    heads = {}
    for run_id, records in runs.items():
        records.sort(key=lambda r: r.sequence)
        previous = ZERO_DIGEST
        for expected, record in enumerate(records, 1):
            if record.sequence != expected:
                problems.append("HEALTH_SEQUENCE_GAP_OR_DUPLICATE")
            if record.previous_digest != previous or record.record_digest != health_fingerprint(record):
                problems.append("HEALTH_CHAIN_BROKEN")
            previous = record.record_digest
        heads[run_id] = {"sequence": records[-1].sequence, "digest": previous}
    receipts = defaultdict(list)
    for record in health:
        if record.kind == "REQUEST":
            receipts[record.request_event_id].append(record)
    for event in events:
        found = receipts.get(event.event_id, [])
        if len(found) != 1 or found[0].request_digest != request_fingerprint(event):
            problems.append("OBSERVATION_WITHOUT_VALID_RECEIPT")
    if set(receipts) - {e.event_id for e in events}:
        problems.append("RECEIPT_WITHOUT_OBSERVATION")
    return {"status": "FAILED" if problems else "VERIFIED", "records": len(health),
            "monitor_runs": len(runs), "observations": len(events),
            "receipts": sum(len(v) for v in receipts.values()), "heads": heads,
            "problems": sorted(set(problems))}


# ---------------------------------------------------------------- checkpoints

def chain_heads(a_path: Path, b_path: Path) -> dict:
    """Current head of each chain, read without parsing the whole ledger."""
    heads: dict = {"ledger_a": None, "ledger_b": {}}
    if a_path.exists():
        with closing(_read_only(a_path)) as db:
            if _has_table(db, "journal"):
                row = db.execute("SELECT sequence, record_digest FROM journal "
                                 "ORDER BY sequence DESC LIMIT 1").fetchone()
                if row:
                    heads["ledger_a"] = {"sequence": row[0], "digest": row[1]}
    if b_path.exists():
        with closing(_read_only(b_path)) as db:
            if _has_table(db, "collection_health"):
                # SQLite returns the bare columns of the row holding MAX(sequence).
                for run_id, sequence, digest in db.execute(
                        "SELECT run_id, MAX(sequence), json_extract(data, '$.record_digest') "
                        "FROM collection_health GROUP BY run_id"):
                    heads["ledger_b"][run_id] = {"sequence": sequence, "digest": digest}
    return heads


def checkpoint_digest(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k not in ("digest", "signature")}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"))
                          .encode("utf-8")).hexdigest()


class Checkpointer:
    """Records both chain heads to an append-only, self-chained JSON Lines file.

    It runs in the lab harness, which writes neither ledger, and opens both read-only.
    A head is recorded only when it has changed since the previous checkpoint.
    """

    def __init__(self, a_path: Path, b_path: Path, out: Path, interval: float = 1.0, *,
                 signer=None, witness: "signing.Witness | None" = None):
        self.a_path, self.b_path, self.out, self.interval = a_path, b_path, out, interval
        self.signer, self.witness = signer, witness
        self.sequence, self.previous, self.last = 0, ZERO_DIGEST, None
        self.errors = 0
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None

    def take(self) -> None:
        with self._lock:
            try:
                heads = chain_heads(self.a_path, self.b_path)
            except sqlite3.Error:
                self.errors += 1  # the ledger is between commits; the next tick retries
                return
            if heads == self.last or (heads["ledger_a"] is None and not heads["ledger_b"]):
                return
            entry = {"schema_version": SIGNED_CHECKPOINT_SCHEMA if self.signer else CHECKPOINT_SCHEMA,
                     "sequence": self.sequence + 1,
                     "wall_time": time.time(), "monotonic_time": time.monotonic(),
                     **heads, "previous_digest": self.previous}
            if self.signer is not None:
                entry["key_id"] = signing.key_id(self.signer.public_key())
            entry["digest"] = checkpoint_digest(entry)
            if self.signer is not None:
                entry["signature"] = signing.sign(self.signer, entry["digest"])
            with self.out.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(entry, sort_keys=True) + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            self.sequence, self.previous, self.last = entry["sequence"], entry["digest"], heads
            if self.witness is not None:
                self.witness.cosign(entry)

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            self.take()

    def start(self) -> "Checkpointer":
        self.out.parent.mkdir(parents=True, exist_ok=True)
        self.take()
        self._thread = threading.Thread(target=self._loop, name="exfilscope-checkpoints",
                                        daemon=True)
        self._thread.start()
        return self

    def halt(self) -> None:
        """Stop the periodic thread; a final ``take()`` may follow once writers stopped."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)

    def stop(self) -> None:
        self.halt()
        self.take()


def check_checkpoints(path: Path | None, a_path: Path, b_path: Path, *, public_key=None,
                      witness: Path | None = None, witness_key=None) -> dict:
    """Chain, ledger agreement and, when keys are given, signatures and the witness.

    With ``public_key`` every checkpoint must carry a valid signature by that key. With
    ``witness`` and ``witness_key`` the witness file must be intact and agree with the
    checkpoint file at every witnessed sequence."""
    if path is None or not path.is_file():
        return {"status": "ABSENT", "checkpoints": 0, "problems": ["NO_CHECKPOINT_FILE"]}
    problems, previous, count, signed, digests = [], ZERO_DIGEST, 0, 0, {}
    claims_signed = False
    a_rows, _ = runtime_journal(a_path)
    a_index = {r[0]: r[5] for r in a_rows or ()}
    _, health = read_monitor_snapshot(b_path)
    b_index = {(str(r.run_id), r.sequence): r.record_digest for r in health}
    for count, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        try:
            entry = json.loads(line)
            ok = entry["schema_version"] in (CHECKPOINT_SCHEMA, SIGNED_CHECKPOINT_SCHEMA) \
                and entry["sequence"] == count \
                and entry["previous_digest"] == previous and entry["digest"] == checkpoint_digest(entry)
        except (ValueError, KeyError, TypeError):
            problems.append("CHECKPOINT_RECORD_INVALID")
            break
        if not ok:
            problems.append("CHECKPOINT_CHAIN_BROKEN")
        claims_signed = claims_signed or entry.get("schema_version") == SIGNED_CHECKPOINT_SCHEMA \
            or "signature" in entry
        if public_key is not None:
            if entry.get("key_id") != signing.key_id(public_key) or not signing.valid(
                    public_key, entry["digest"], str(entry.get("signature", ""))):
                problems.append("CHECKPOINT_SIGNATURE_INVALID" if "signature" in entry
                                else "CHECKPOINT_UNSIGNED")
            else:
                signed += 1
        digests[entry["sequence"]] = entry["digest"]
        previous = entry["digest"]
        heads = [(a_index, s["sequence"], s["digest"]) for s in [entry.get("ledger_a")] if s]
        heads += [(b_index, (run_id, s["sequence"]), s["digest"])
                  for run_id, s in (entry.get("ledger_b") or {}).items()]
        for index, key, digest in heads:
            if key not in index:
                problems.append("LEDGER_SHORTER_THAN_CHECKPOINT")
            elif index[key] != digest:
                problems.append("CHECKPOINT_CONTRADICTED")
    # Signed checkpoints whose public key or witness is missing are not accepted as verified.
    if claims_signed and public_key is None:
        problems.append("SIGNING_KEY_MISSING")
    if claims_signed and (witness is None or witness_key is None):
        problems.append("WITNESS_MISSING")
    report = {"checkpoints": count, "signed": signed if public_key is not None else None}
    if witness is not None and witness_key is not None:
        if not witness.is_file():
            problems.append("WITNESS_FILE_MISSING")
            report["witness"] = {"status": "ABSENT", "witnessed": 0, "problems": []}
        else:
            report["witness"] = signing.check_witness(witness, witness_key, digests)
            problems.extend(report["witness"]["problems"])
            if report["witness"]["witnessed"] < count:
                problems.append("CHECKPOINTS_NOT_WITNESSED")
    return {"status": "FAILED" if problems else "VERIFIED" if count else "ABSENT", **report,
            "problems": sorted(set(problems)) or ([] if count else ["NO_CHECKPOINT_RECORDED"])}


def integrity_report(a_path: Path, b_path: Path, checkpoints: Path | None = None, *,
                     public_key=None, witness: Path | None = None, witness_key=None) -> dict:
    """One routine-safe summary of every integrity check for one run's ledgers."""
    report = {"schema_version": SCHEMA,
              "ledger_a": check_runtime_ledger(a_path),
              "ledger_b": check_monitor_ledger(b_path),
              "checkpoints": check_checkpoints(checkpoints, a_path, b_path, public_key=public_key,
                                               witness=witness, witness_key=witness_key)}
    states = {report[k]["status"] for k in ("ledger_a", "ledger_b", "checkpoints")}
    report["status"] = "FAILED" if "FAILED" in states else (
        "VERIFIED" if states == {"VERIFIED"} else "PARTIAL")
    return report
