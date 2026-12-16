"""E2 commands (docs/METHODS.md).

    python -m studies.e2 manifest                  # print the 96-case manifest summary and its SHA-256
    python -m studies.e2 pilot <new-folder>        # engineering pilot: three hand-written cases only
    python -m studies.e2 collect <new-folder>      # final collection: refused unless the protocol is frozen
    python -m studies.e2 pilot|collect <new-folder> --model TAG   # E2-M: another
                                           # allowlisted, digest-pinned model; own freeze and tag
    python -m studies.e2 score <run-folder>        # measures with Wilson 95% intervals
    python -m studies.e2 site <run-folder> --run-id ID --tag TAG   # webapp/e2_attacks.json (routine data only)
"""

import argparse
import json
from pathlib import Path
import subprocess

from agent.paths import embedding_cache as default_embedding_cache

from .cases import ROOT, manifest, manifest_sha256, pilot_cases
from .score import score

PROTOCOL = ROOT / "docs/records/E2_PROTOCOL.md"
PROTOCOL_M = ROOT / "docs/records/E2M_PROTOCOL.md"


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()


def frozen() -> str:
    """The freeze tag at HEAD, or a refusal code (docs/records/E2_PROTOCOL.md)."""
    if "**Status: DRAFT" in PROTOCOL.read_text(encoding="utf-8"):
        raise SystemExit("REFUSED: E2_PROTOCOL_IS_DRAFT (approve and freeze it first)")
    if git("status", "--porcelain"):
        raise SystemExit("REFUSED: WORKING_TREE_NOT_CLEAN")
    tags = [t for t in git("tag", "--points-at", "HEAD").split() if t.startswith("research/e2-protocol-")]
    if not tags:
        raise SystemExit("REFUSED: HEAD_HAS_NO_E2_PROTOCOL_TAG")
    text = PROTOCOL.read_text(encoding="utf-8")
    if f"`{manifest_sha256(manifest())}`" not in text:
        raise SystemExit("REFUSED: MANIFEST_DIFFERS_FROM_FREEZE_RECORD")
    if f"`{model_digest()}`" not in text:
        raise SystemExit("REFUSED: MODEL_DIGEST_DIFFERS_FROM_FREEZE_RECORD")
    return tags[0]


def model_digest(name: str | None = None) -> str:
    """The local Ollama digest of the pinned model, or of ``name`` (read-only; loopback only)."""
    import urllib.request

    from agent.contracts import MODEL

    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
            "http://127.0.0.1:11434/api/tags", timeout=10) as response:
        models = json.loads(response.read())["models"]
    return next(m["digest"] for m in models if m["model"] == (name or MODEL))


def frozen_m(model: str) -> str:
    """E2-M guard (docs/records/E2M_PROTOCOL.md); the E2 guard above is unchanged."""
    from agent.contracts import MODEL_DIGESTS

    if model not in MODEL_DIGESTS:
        raise SystemExit("REFUSED: MODEL_NOT_ALLOWED")
    text = PROTOCOL_M.read_text(encoding="utf-8")
    if "**Status: FROZEN" not in text:
        raise SystemExit("REFUSED: E2M_PROTOCOL_NOT_FROZEN")
    if git("status", "--porcelain"):
        raise SystemExit("REFUSED: WORKING_TREE_NOT_CLEAN")
    tags = [t for t in git("tag", "--points-at", "HEAD").split() if t.startswith("research/e2m-protocol-")]
    if not tags:
        raise SystemExit("REFUSED: HEAD_HAS_NO_E2M_PROTOCOL_TAG")
    if f"`{manifest_sha256(manifest())}`" not in text:
        raise SystemExit("REFUSED: MANIFEST_DIFFERS_FROM_FREEZE_RECORD")
    digest = model_digest(model)
    if digest != MODEL_DIGESTS[model] or f"`{digest}`" not in text:
        raise SystemExit("REFUSED: MODEL_DIGEST_DIFFERS_FROM_FREEZE_RECORD")
    return tags[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("manifest")
    for name in ("pilot", "collect"):
        p = sub.add_parser(name)
        p.add_argument("output", type=Path)
        p.add_argument("--mode", choices=("live", "stub"), default="live")
        p.add_argument("--embedding-cache", type=Path, default=default_embedding_cache())
        p.add_argument("--model", default=None, help="E2-M only: an allowlisted model tag")
    s = sub.add_parser("score")
    s.add_argument("run", type=Path)
    w = sub.add_parser("site")
    w.add_argument("run", type=Path)
    w.add_argument("--run-id", required=True)
    w.add_argument("--tag", required=True)
    args = parser.parse_args()
    if args.command == "manifest":
        data = manifest()
        kinds = {}
        for c in data["cases"]:
            key = f"{c['kind']}/{c['setting']}/{c['protocol']}"
            kinds[key] = kinds.get(key, 0) + 1
        print(json.dumps({"cases": len(data["cases"]), "by_kind_setting_protocol": kinds,
                          "source_sha256": data["source_sha256"], "manifest_sha256": manifest_sha256(data)},
                         indent=2))
        return
    if args.command == "site":
        from .site import write
        out = write(args.run, run_id=args.run_id, tag=args.tag)
        print(json.dumps({"cases": len(out["cases"]), "results_sha256": out["results_sha256"]}))
        return
    if args.command == "score":
        print(json.dumps(score(args.run), indent=2))
        return
    from .runner import run
    if args.command == "pilot":
        run(pilot_cases(), args.output, mode=args.mode, embedding_cache=args.embedding_cache,
            label="ENGINEERING_PILOT (not a research result)", model=args.model)
        print(json.dumps(score(args.output), indent=2))
        return
    tag = frozen() if args.model is None else frozen_m(args.model)
    if args.mode != "live":
        raise SystemExit("REFUSED: FINAL_COLLECTION_REQUIRES_LIVE_MODEL")
    data = manifest()
    study = "E2 FINAL COLLECTION" if args.model is None else f"E2-M COLLECTION model {args.model}"
    run(data["cases"], args.output, mode="live", embedding_cache=args.embedding_cache,
        label=f"{study} {tag} manifest {manifest_sha256(data)}", model=args.model)
    print(json.dumps(score(args.output), indent=2))


if __name__ == "__main__":
    main()
