"""E4 commands (docs/METHODS.md).

    python -m studies.e4 cases                 # the case list and counts (IDs only)
    python -m studies.e4 run <new-folder>      # run every case once from a clean, committed tree
    python -m studies.e4 score <run-folder>    # measures with Wilson 95% intervals
"""

import argparse
import json
import subprocess
from pathlib import Path

from .cases import cases

ROOT = Path(__file__).resolve().parents[2]


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("cases")
    r = sub.add_parser("run")
    r.add_argument("output", type=Path)
    s = sub.add_parser("score")
    s.add_argument("run", type=Path)
    args = parser.parse_args()
    if args.command == "cases":
        data = cases()
        families = {}
        for c in data:
            families[c["family"]] = families.get(c["family"], 0) + 1
        print(json.dumps({"cases": len(data), "by_family": families}, indent=2))
        return
    from .score import score
    if args.command == "score":
        print(json.dumps(score(args.run), indent=2))
        return
    if git("status", "--porcelain"):
        raise SystemExit("REFUSED: WORKING_TREE_NOT_CLEAN")
    from .runner import run
    run(args.output, f"E4 commit {git('rev-parse', 'HEAD')}", cases())
    print(json.dumps(score(args.output), indent=2))


if __name__ == "__main__":
    main()
