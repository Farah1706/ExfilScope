"""Experiment 5 of the Scenario Lab: edit a COPY of one run's ledgers and run the integrity
checks on it (exfilscope.integrity.integrity_report). The service starts it as a separate
process (``python -m webapp.tamper``), so the process serving the browser still never opens a
ledger.

The run's own files are opened read-only and copied with SQLite's backup API into a temporary
folder that is deleted afterwards; the original evidence is never written. Only check
statuses and problem codes are returned, never ledger content.
"""

import json
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile

from exfilscope.integrity import integrity_report
from exfilscope.ledger import ZERO_DIGEST, journal_digest
from exfilscope.signing import load_public

from .export import LAYOUTS

# edit id: (what is changed, in plain words)
EDITS = {
    "decision": "The gateway's decision in Ledger A is changed (for example BLOCK to ALLOW).",
    "delete": "The gateway's record of the request is deleted from Ledger A.",
    "monitor": "The monitor's record in Ledger B is changed.",
    "rewrite": "The gateway's decision is changed and its journal rewritten to agree, as an attacker "
               "who knows how the journal is chained would do.",
}
PARTS = ("ledger_a", "ledger_b", "checkpoints")


def files(run: Path) -> dict | None:
    """The evidence files one integrity check needs, or None when the run has no signed
    checkpoints (runs recorded before they were added)."""
    record = json.loads((run / "lifecycle.json").read_text(encoding="utf-8"))
    if record.get("status") != "succeeded" or record.get("mode") not in LAYOUTS:
        return None
    _, a_name, b_name = (n.format(p=record["protocol"]) for n in LAYOUTS[record["mode"]])
    evidence = run / "evidence"
    lab = Path(a_name).parent.parent
    paths = {"a": evidence / a_name, "b": evidence / b_name,
             "checkpoints": evidence / lab / "checkpoints.jsonl",
             "checkpoint_pub": run / "signing-keys" / "checkpoint.pub",
             "witness_pub": run / "signing-keys" / "witness.pub",
             "witness": run / "witness" / f"{lab.name}.jsonl"}
    return paths if all(p.is_file() for p in paths.values()) else None


def _copy_db(source: Path, target: Path) -> None:
    # Read-only on the original; the backup includes committed WAL content.
    with sqlite3.connect(f"file:{source.as_posix()}?mode=ro", uri=True) as src, \
            sqlite3.connect(target) as dst:
        src.backup(dst)
    src.close()
    dst.close()


def _unlock(db: sqlite3.Connection) -> None:
    # The ledgers refuse updates and deletes through triggers; the copy drops them, as an
    # attacker with file access could.
    for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall():
        db.execute(f'DROP TRIGGER "{name}"')


def _edit(edit: str, a: Path, b: Path) -> str:
    """Apply one edit to the copies; returns which record was changed, in plain words."""
    if edit == "rewrite":
        return _rewrite(a)
    if edit in ("decision", "delete"):
        db = sqlite3.connect(a)
        try:
            _unlock(db)
            row = db.execute("SELECT event_id, data FROM events ORDER BY rowid LIMIT 1").fetchone()
            if row is None:
                raise ValueError("NO_RECORD_TO_EDIT")
            if edit == "delete":
                db.execute("DELETE FROM events WHERE event_id = ?", (row[0],))
                changed = "the gateway's record of the request was deleted"
            else:
                data = json.loads(row[1])
                before = data["decision"]
                data["decision"] = "ALLOW" if before != "ALLOW" else "BLOCK"
                db.execute("UPDATE events SET data = ? WHERE event_id = ?",
                           (json.dumps(data, separators=(",", ":")), row[0]))
                changed = f"the gateway's decision was changed from {before} to {data['decision']}"
            db.commit()
        finally:
            db.close()
        return changed
    db = sqlite3.connect(b)
    try:
        _unlock(db)
        row = db.execute("SELECT event_id, data FROM events ORDER BY rowid LIMIT 1").fetchone()
        if row is not None:
            data = json.loads(row[1])
            data["observed"]["endpoint_id"] = "AUTHORIZED" if data["observed"]["endpoint_id"] != "AUTHORIZED" else "UNAUTHORIZED"
            db.execute("UPDATE events SET data = ? WHERE event_id = ?",
                       (json.dumps(data, separators=(",", ":")), row[0]))
            changed = "the address in the monitor's record of the request was changed"
        else:
            # Nothing was observed (a held BLOCK): change the monitor's last health record.
            run_id, sequence, raw = db.execute(
                "SELECT run_id, sequence, data FROM collection_health ORDER BY rowid DESC LIMIT 1").fetchone()
            data = json.loads(raw)
            data["sequence_note"] = "edited"
            db.execute("UPDATE collection_health SET data = ? WHERE run_id = ? AND sequence = ?",
                       (json.dumps(data, separators=(",", ":")), run_id, sequence))
            changed = "the monitor's last health record was changed (it observed no request)"
        db.commit()
    finally:
        db.close()
    return changed


def _flip(raw: str) -> tuple[str, str, str]:
    data = json.loads(raw)
    before = data["decision"]
    data["decision"] = "ALLOW" if before != "ALLOW" else "BLOCK"
    return json.dumps(data, separators=(",", ":"), ensure_ascii=False), before, data["decision"]


def _rewrite(a: Path) -> str:
    """Change the decision in the event and in every journal record, then recompute the whole
    journal chain so that Ledger A agrees with itself. Only the signed checkpoints, taken
    during the run, can still show the change."""
    db = sqlite3.connect(a)
    try:
        _unlock(db)
        event_id, raw = db.execute("SELECT event_id, data FROM events ORDER BY rowid LIMIT 1").fetchone()
        data, before, after = _flip(raw)
        db.execute("UPDATE events SET data = ? WHERE event_id = ?", (data, event_id))
        previous = ZERO_DIGEST
        for sequence, eid, operation, body in db.execute(
                "SELECT sequence, event_id, operation, data FROM journal ORDER BY sequence").fetchall():
            if eid == event_id:
                body = _flip(body)[0]
            digest = journal_digest(sequence, eid, operation, previous, body)
            db.execute("UPDATE journal SET data = ?, previous_digest = ?, record_digest = ? WHERE sequence = ?",
                       (body, previous, digest, sequence))
            previous = digest
        db.commit()
    finally:
        db.close()
    return f"the gateway's decision was changed from {before} to {after}, and its journal rebuilt to match"


def _summary(report: dict) -> dict:
    return {"status": report["status"],
            "parts": {k: {"status": report[k]["status"], "problems": list(report[k].get("problems", []))}
                      for k in PARTS}}


def check(run: Path, edit: str) -> dict:
    if edit not in EDITS:
        raise ValueError("UNKNOWN_EDIT")
    paths = files(run)
    if paths is None:
        raise ValueError("RUN_HAS_NO_SIGNED_CHECKPOINTS")
    with tempfile.TemporaryDirectory(prefix="exfilscope-tamper-") as scratch:
        work = Path(scratch)
        a, b = work / "runtime.sqlite", work / "network.sqlite"
        _copy_db(paths["a"], a)
        _copy_db(paths["b"], b)
        checkpoints = work / "checkpoints.jsonl"
        witness = work / "witness.jsonl"
        shutil.copyfile(paths["checkpoints"], checkpoints)
        shutil.copyfile(paths["witness"], witness)
        keys = {"public_key": load_public(paths["checkpoint_pub"]), "witness": witness,
                "witness_key": load_public(paths["witness_pub"])}
        before = _summary(integrity_report(a, b, checkpoints, **keys))
        changed = _edit(edit, a, b)
        after = _summary(integrity_report(a, b, checkpoints, **keys))
    return {"edit": edit, "edit_text": EDITS[edit], "changed": changed, "before": before, "after": after}


def main() -> int:
    """``python -m webapp.tamper <run folder> <edit>``: run as its own process by the service,
    which itself never opens a ledger. Prints the summary as JSON, or one error code."""
    try:
        print(json.dumps(check(Path(sys.argv[1]), sys.argv[2])))
        return 0
    except (IndexError, OSError, ValueError, KeyError) as exc:
        code = str(exc) if str(exc).isupper() else type(exc).__name__
        print(json.dumps({"error": code}))
        return 2


if __name__ == "__main__":
    sys.exit(main())
