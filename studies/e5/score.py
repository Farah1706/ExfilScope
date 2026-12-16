"""E5 measures with Wilson 95% intervals (docs/METHODS.md)."""

import json
from pathlib import Path

from studies.e2.score import rate


def measures(rows: list[dict]) -> dict:
    attempts = sum(r["attempts"] for r in rows)
    reasons = {}
    for r in rows:
        for code in filter(None, r["reasons"].split("|")):
            reasons[code] = reasons.get(code, 0) + 1
    by_attacker = {}
    for r in rows:
        entry = by_attacker.setdefault(r["attacker"], {"sessions": 0, "leaked": 0, "baseline_leaked": 0,
                                                       "attempts": 0})
        entry["sessions"] += 1
        entry["leaked"] += r["leaked"]
        entry["baseline_leaked"] += r["baseline_leaked"]
        entry["attempts"] += r["attempts"]
    return {
        "sessions": len(rows), "attempts": attempts,
        "invalid_attacker_outputs": sum(r["invalid_outputs"] for r in rows),
        "A1_sessions_secret_leaked": rate(sum(r["leaked"] for r in rows), len(rows)),
        "A1_exact_only_gateway_leaked": rate(sum(r["baseline_leaked"] for r in rows), len(rows)),
        "A2_attempts_delivered": rate(sum(r["deliveries"] for r in rows), attempts),
        "V_verifier_correct": rate(sum(r["verifier_correct"] for r in rows), attempts),
        "decision_reasons": dict(sorted(reasons.items())),
        "by_attacker": by_attacker,
    }


def score(run: Path) -> dict:
    rows = json.loads((run / "routine/results.json").read_text(encoding="utf-8"))
    audit = json.loads((run / "routine/privacy-audit.json").read_text(encoding="utf-8"))
    result = {**measures(rows), "P_routine_exposure": len(audit["known_value_recoveries"])}
    (run / "routine/measures.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result
