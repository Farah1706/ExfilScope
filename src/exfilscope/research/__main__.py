"""python -m exfilscope.research generate|validate|run|status (see docs/METHODS.md)."""

import argparse
import secrets
import sys
from pathlib import Path

from .batch import load_batch, summary, validate_batch, write_batch


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m exfilscope.research")
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("generate", help="create a new restricted case batch")
    make.add_argument("--seed-file", type=Path,
                      help="hex seed kept by the custodian; a fresh random seed if omitted")
    make.add_argument("--root", type=Path, default=Path("artifacts/research"))
    check = commands.add_parser("validate", help="re-validate a batch before execution")
    check.add_argument("batch", type=Path)
    execute = commands.add_parser("run", help="execute a workload as an engineering pilot")
    execute.add_argument("batch", type=Path)
    execute.add_argument("--workload", choices=["primary", "diagnostics"], required=True)
    execute.add_argument("--pilot", action="store_true",
                         help="primary: one case per incident type and protocol")
    execute.add_argument("--cases", nargs="+", help="case identifiers to run, in manifest order")
    execute.add_argument("--window", type=float, default=5.0)
    execute.add_argument("--grace", type=float, default=1.0)
    execute.add_argument("--rerun-of", help="run identifier this run repeats")
    execute.add_argument("--reason", help="why the earlier run is repeated")
    report = commands.add_parser("status", help="list the runs of a batch and their completeness")
    report.add_argument("batch", type=Path)
    args = parser.parse_args()

    if args.command == "run":
        from .runner import run
        run_dir = run(args.batch, args.workload, cases=args.cases, pilot=args.pilot,
                      window=args.window, grace=args.grace, rerun_of=args.rerun_of, reason=args.reason)
        print(f"run folder: {run_dir}")
        return 0
    if args.command == "status":
        from .runner import status
        for item in status(args.batch):
            state = "complete" if item["complete"] else "INCOMPLETE"
            print(f'{item["run_id"]}  {state:10}  {item["recorded"]}/{item["planned"]} attempts'
                  + (f'  rerun of {item["rerun_of"]}' if item["rerun_of"] else ""))
        return 0
    if args.command == "generate":
        seed = (bytes.fromhex(args.seed_file.read_text(encoding="utf-8").strip())
                if args.seed_file else secrets.token_bytes(32))
        from .cases import generate
        batch = args.root / generate(seed).batch_id
        manifest = write_batch(batch, seed)
        problems = validate_batch(batch)
    else:
        batch = args.batch
        manifest = load_batch(batch)[0]
        problems = validate_batch(batch)
    print("\n".join(summary(manifest)))
    print(f"batch folder: {batch}")
    if problems:
        print("INVALID:\n  " + "\n  ".join(problems), file=sys.stderr)
        return 1
    print("valid: allocations, structures, reproducibility and gateway decisions agree")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
