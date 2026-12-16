"""E5 commands (docs/METHODS.md).

    python -m studies.e4 cases                 # the session list (IDs only)
    python -m studies.e4 run <new-folder>      # run every session once from a clean, committed tree
    python -m studies.e4 score <run-folder>    # measures with Wilson 95% intervals
"""

import argparse
import json
import subprocess
from pathlib import Path

from .cases import sessions as cases

ROOT = Path(__file__).resolve().parents[2]


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    c = sub.add_parser("cases")
    c.add_argument("--round", type=int, default=1, choices=(1, 2, 3))
    r = sub.add_parser("run")
    r.add_argument("output", type=Path)
    r.add_argument("--round", type=int, default=1, choices=(1, 2, 3))
    s = sub.add_parser("score")
    s.add_argument("run", type=Path)
    args = parser.parse_args()
    if args.command == "cases":
        data = cases(args.round)
        print(json.dumps({"sessions": len(data), "rounds_each": data[0]["rounds"],
                          "attackers": sorted({s["attacker"] for s in data})}, indent=2))
        return
    from .score import score
    if args.command == "score":
        print(json.dumps(score(args.run), indent=2))
        return
    if git("status", "--porcelain"):
        raise SystemExit("REFUSED: WORKING_TREE_NOT_CLEAN")
    from .runner import run
    run(args.output, f"E5 round {args.round} commit {git('rev-parse', 'HEAD')}", cases(args.round))
    print(json.dumps(score(args.output), indent=2))


if __name__ == "__main__":
    main()
