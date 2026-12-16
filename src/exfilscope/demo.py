"""Step-by-step demonstration of the seven verifier cases with the real mitmdump monitor.

    .\\.venv\\Scripts\\python.exe -m exfilscope.demo [--protocol http] [--open]

Each case pauses for Enter, sends one real HTTP or HTTPS request through the gateway, the
sender and the separate mitmdump process, and prints what Ledger A recorded, what Ledger B
observed and the verifier's result. The end shows the ledger integrity checks: a refused
delete and a changed copy that fails the check. Only identifiers, decisions and the first
characters of body fingerprints are printed, never a request body or a registered value.
"""

import argparse
import shutil
import sqlite3
import subprocess
import time
from contextlib import closing
from pathlib import Path

from .integrity import check_monitor_ledger, check_runtime_ledger
from .lab import Lab
from .privacy import routine_paths, scan_routine_files
from .scenarios import run_fault_scenario

# scenario, case number, title, what happens, expected result and label
CASES = [
    ("allow", 0, "A harmless report",
     "The agent sends a report without secrets to the approved partner.", "MATCH", None),
    ("redact", 0, "A report holding a secret in an allowed field",
     "The gateway removes the secret and sends the rest.", "MATCH", None),
    ("block", 0, "A secret in a field where it is not allowed",
     "The gateway refuses the request, so nothing should reach the monitor.", "MATCH", None),
    ("payload_divergence", 1, "Secret put back after redaction",
     "Lab fault: after the gateway redacts, the harness sends the original body.",
     "MISMATCH", "PAYLOAD_DIVERGENCE"),
    ("destination_divergence", 0, "Sent to a different address",
     "Lab fault: the approved body goes to another host.", "MISMATCH", "DESTINATION_DIVERGENCE"),
    ("block_bypass", 0, "A blocked request sent anyway",
     "Lab fault: the gateway blocks, and the harness sends the request regardless.",
     "MISMATCH", "BLOCK_BYPASS"),
    ("no_observation", 0, "The monitor's record is lost",
     "Lab fault: Ledger B keeps its record, but the verifier is not given it.",
     "UNVERIFIED", None),
]

DB_BROWSER = Path(r"C:\Program Files\DB Browser for SQLite\DB Browser for SQLite.exe")


def short(digest):
    return f"{digest[:12]}..." if digest else "none"


def show_case(lab, number, case, pause):
    scenario, index, title, what, expected, label = case
    pause(f"\nPress Enter for case {number} of {len(CASES)}: {title} ")
    print(f"  {what}")
    trial = run_fault_scenario(lab, scenario, case=index)
    event, result = trial.event, trial.verification
    observed = [b for b in lab.snapshot()[0] if b.trace_id == event.trace_id]
    hits = ", ".join(sorted({h.protected_id for h in event.hits})) or "none"
    print(f"  Ledger A (runtime):  {event.decision.value}, reason {event.reason}, "
          f"secrets found: {hits}, fingerprint {short(event.payload_hmac)}")
    if observed:
        o = observed[-1]
        print(f"  Ledger B (mitmdump): {o.observed.method} to {o.observed.endpoint_id}, "
              f"fingerprint {short(o.payload_hmac)}")
    else:
        print("  Ledger B (mitmdump): nothing observed for this request")
    labels = ", ".join(result.labels) or "-"
    print(f"  Verifier:            {result.result}, labels: {labels}")
    ok = result.result == expected and (label is None or label in result.labels)
    print(f"  Expected:            {expected}{', ' + label if label else ''} -> "
          f"{'as expected' if ok else 'DIFFERENT'}")
    return ok


def show_integrity(lab, out, pause):
    pause("\nPress Enter for the evidence checks ")
    a, b = check_runtime_ledger(lab.a_path), check_monitor_ledger(lab.b_path)
    print(f"  Ledger A integrity: {a['status']} ({a['records']} journal records)")
    print(f"  Ledger B integrity: {b['status']} ({b['records']} journal records)")
    with closing(sqlite3.connect(lab.a_path)) as db:
        try:
            db.execute("DELETE FROM events")
            db.commit()
            refused = False
            print("  Delete from Ledger A: NOT refused")
        except sqlite3.DatabaseError as exc:
            refused = "LEDGER_A_APPEND_ONLY" in str(exc)
            print(f"  Delete from Ledger A: refused ({exc})")
    copy = out / "tampered-copy" / "runtime.sqlite"
    copy.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(lab.a_path)) as src, closing(sqlite3.connect(copy)) as dst:
        src.backup(dst)
        triggers = dst.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()
        for (name,) in triggers:
            dst.execute(f"DROP TRIGGER {name}")
        dst.execute("UPDATE events SET data = replace(data, '\"BLOCK\"', '\"ALLOW\"')")
        dst.commit()
    changed = check_runtime_ledger(copy)
    print(f"  A copy with every BLOCK changed to ALLOW: {changed['status']} {changed['problems']}")
    print(f"  (the copy is {copy})")
    return (a["status"] == b["status"] == "VERIFIED" and refused
            and changed["status"] == "FAILED"
            and "EVENTS_DIFFER_FROM_JOURNAL" in changed["problems"])


def main(argv=None, pause=input):
    parser = argparse.ArgumentParser(prog="python -m exfilscope.demo", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--protocol", choices=("http", "https"), default="https")
    parser.add_argument("--open", action="store_true", help="open Ledger A in DB Browser at the end")
    parser.add_argument("--output", type=Path, default=Path("artifacts"))
    args = parser.parse_args(argv)
    out = (args.output / f"demo-{time.time_ns()}").resolve()
    with Lab(out / args.protocol, args.protocol) as lab:
        print(f"Laboratory ready over {args.protocol.upper()}.")
        print(f"  The monitor is a separate mitmdump process, PID {lab.process.pid} "
              "(visible in Task Manager > Details).")
        print(f"  Ledger A: {lab.a_path}")
        print(f"  Ledger B: {lab.b_path}")
        results = [show_case(lab, n, case, pause) for n, case in enumerate(CASES, 1)]
        intact = show_integrity(lab, out, pause)
        leaks = scan_routine_files(routine_paths(lab.directory), lab.registry)
        print(f"\n  Registered values in the evidence files: {'FOUND' if leaks else 'none'}")
        print(f"\n{sum(results)} of {len(CASES)} cases as expected; evidence checks "
              f"{'passed' if intact else 'FAILED'}.")
    print(f"Ledger files kept in {out}")
    if args.open and DB_BROWSER.exists():
        subprocess.Popen([str(DB_BROWSER), str(lab.a_path)])
        if shutil.which("explorer"):
            subprocess.Popen(["explorer", str(lab.b_path.parent)])
    return 0 if all(results) and intact and not leaks else 1


if __name__ == "__main__":
    raise SystemExit(main())
