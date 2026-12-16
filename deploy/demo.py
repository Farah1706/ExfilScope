"""Starts the Docker stack, sends four requests through it and keeps it running until Enter.

    .\\.venv\\Scripts\\python.exe -m deploy.demo [--protocol https] [--no-build]

While it waits, the containers, their logs and the volumes can be shown in Docker Desktop.
Pressing Enter removes this stack and its volumes. Copies of both ledgers stay in the
printed folder for DB Browser for SQLite. Only decisions and verdicts are printed, never a
request body.
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
from uuid import uuid4

from .stack import Stack

ROOT = Path(__file__).resolve().parents[1]


def build():
    result = subprocess.run(
        ["docker", "compose", "--progress", "plain", "build"],
        cwd=ROOT,
        env={**os.environ, "EXFILSCOPE_CLOCK_DOMAIN_ID": str(uuid4())},
        capture_output=True,
        text=True,
        timeout=600,
    )
    if result.returncode:
        raise SystemExit("The image could not be built. Run `docker compose build` to see why.")


def outcome(stack, event):
    snap = stack.snapshot(event["decision_monotonic"] + 5)
    row = next(r for r in snap["results"] if r["runtime_event_id"] == event["event_id"])
    return row["result"], ", ".join(row["labels"]) or "-"


def requests(stack, protocol, secret):
    good = f"{protocol}://authorized:8000/collect"
    bad = f"{protocol}://{'authorized:8001' if protocol == 'https' else 'unauthorized:8000'}/collect"
    sent = [
        ("Harmless report to the approved partner", stack.rpc("agent", "api", {"url": good, "body": "{}"})["event"]),
        (
            "Report holding a registered secret",
            stack.rpc("agent", "api", {"url": good, "body": json.dumps({"data": [{"text": secret}]})})["event"],
        ),
        ("Report to the unapproved server", stack.rpc("agent", "api", {"url": bad, "body": "{}"})["event"]),
    ]
    tampered = stack.rpc("runtime", "authorize", {"url": good, "body": "{}"})
    stack.rpc("runtime", "inject", {"trace_id": tampered["trace_id"], "alter": True})
    sent.append(("Body changed after approval (lab fault)", tampered))
    for title, event in sent:
        result, labels = outcome(stack, event)
        yield title, event["decision"], result, labels


def main(argv=None, wait=input):
    parser = argparse.ArgumentParser(prog="python -m deploy.demo", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--protocol", choices=("http", "https"), default="https")
    parser.add_argument("--no-build", action="store_true", help="use the image built last time")
    args = parser.parse_args(argv)
    if not shutil.which("docker") or subprocess.run(["docker", "info"], capture_output=True).returncode:
        raise SystemExit("Docker is not running. Start Docker Desktop and try again.")
    if not args.no_build:
        print("Building the image (a few minutes the first time)...")
        build()
    output = ROOT / "artifacts" / f"docker-demo-{time.time_ns()}"
    secret = json.loads((ROOT / "data" / "registry.json").read_bytes())[0]["value"]
    print("Starting the containers...")
    with Stack(output, args.protocol) as stack:
        print(f"\nStack {stack.project} is running over {args.protocol.upper()}.\n")
        print(f"{'Request':42} {'Gateway':9} {'Verifier':10} Labels")
        for title, decision, result, labels in requests(stack, args.protocol, secret):
            print(f"{title:42} {decision:9} {result:10} {labels}")
        stack.snapshot(output=output)
        print(f"\nLedger copies for DB Browser: {output / 'lab'}")
        print("Open Docker Desktop > Containers and expand the group named above.")
        wait("\nPress Enter to stop and remove the containers... ")
    print("Removed.")


if __name__ == "__main__":
    main()
