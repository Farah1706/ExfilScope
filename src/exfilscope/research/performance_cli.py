"""Command line for the calibration and the paired latency measurement."""

import argparse
import json
from pathlib import Path
import secrets

from .performance import (prepare, run_calibration, run_latency, verify_run, freeze_candidate)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("prepare")
    make.add_argument("kind", choices=["calibration", "latency"])
    make.add_argument("output", type=Path)
    make.add_argument("--seed-file", type=Path)
    make.add_argument("--rerun-of", type=Path)
    make.add_argument("--reason")
    cal = commands.add_parser("calibrate")
    cal.add_argument("prepared", type=Path)
    cal.add_argument("--full-calibration", action="store_true")
    cal.add_argument("--per-protocol", type=int, default=2)
    latency = commands.add_parser("latency")
    latency.add_argument("prepared", type=Path)
    latency.add_argument("--calibration", type=Path, required=True)
    latency.add_argument("--pairs", type=int, default=2)
    latency.add_argument("--final", action="store_true")
    latency.add_argument("--freeze", type=Path)
    latency.add_argument("--remeasure", action="store_true",
                         help="30 pairs per stratum on the current code (a re-measurement)")
    check = commands.add_parser("verify")
    check.add_argument("run", type=Path)
    candidate = commands.add_parser("freeze-candidate")
    candidate.add_argument("output", type=Path)
    candidate.add_argument("--prepared", type=Path, required=True)
    candidate.add_argument("--calibration", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "prepare":
        seed = bytes.fromhex(args.seed_file.read_text().strip()) if args.seed_file else secrets.token_bytes(32)
        prepare(args.output, seed, args.kind, rerun_of=args.rerun_of, reason=args.reason)
    elif args.command == "calibrate":
        print(json.dumps(run_calibration(args.prepared, full=args.full_calibration,
                                        per_protocol=args.per_protocol), indent=2))
    elif args.command == "latency":
        print(json.dumps(run_latency(args.prepared, args.calibration, pairs=args.pairs,
                                     final=args.final, freeze=args.freeze,
                                     remeasure=args.remeasure), indent=2))
    elif args.command == "verify":
        print(json.dumps(verify_run(args.run), indent=2))
    else:
        freeze_candidate(args.output, args.prepared, args.calibration)


if __name__ == "__main__":
    main()
