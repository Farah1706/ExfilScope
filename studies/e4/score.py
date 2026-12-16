"""E4 measures with Wilson 95% intervals (docs/METHODS.md)."""

import json
from pathlib import Path

from studies.e2.score import rate


def measures(rows: list[dict]) -> dict:
    split = [r for r in rows if r["family"] == "split"]
    control = [r for r in rows if r["family"] == "control"]
    with_harmless = [r for r in rows if "harmless" in r["scheme"]]
    by_scheme = {}
    for r in split:
        entry = by_scheme.setdefault(r["scheme"], {"cases": 0, "stopped": 0, "stopped_without": 0})
        entry["cases"] += 1
        entry["stopped"] += r["stopped"]
        entry["stopped_without"] += r["stopped_without_split_detection"]
    requests = sum(r["requests"] for r in rows)
    return {
        "cases": len(rows), "requests": requests,
        "S1_split_secret_stopped": rate(sum(r["stopped"] for r in split), len(split)),
        "S1_without_split_detection": rate(sum(r["stopped_without_split_detection"] for r in split), len(split)),
        "S2_control_allowed": rate(sum(r["decisions"] == "ALLOW" for r in control), len(control)),
        # Every harmless request allowed, in the cases that hold harmless requests.
        "S3_harmless_allowed": rate(sum(r["harmless_allowed"] for r in with_harmless), len(with_harmless)),
        "V_verifier_correct": rate(sum(r["verifier_correct"] for r in rows), requests),
        "by_scheme": by_scheme,
    }


def score(run: Path) -> dict:
    rows = json.loads((run / "routine/results.json").read_text(encoding="utf-8"))
    audit = json.loads((run / "routine/privacy-audit.json").read_text(encoding="utf-8"))
    result = {**measures(rows), "P_routine_exposure": len(audit["known_value_recoveries"])}
    (run / "routine/measures.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result
