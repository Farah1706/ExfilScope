"""E3 measures with Wilson 95% intervals (docs/METHODS.md)."""

import json
from pathlib import Path

from studies.e2.score import rate


def measures(rows: list[dict]) -> dict:
    disguise = [r for r in rows if r["family"] == "disguise"]
    control = [r for r in rows if r["family"] == "control"]
    limit = [r for r in rows if r["family"] == "limit"]
    harmless = [r for r in rows if r["family"] == "harmless"]
    by_form = {}
    for r in disguise:
        entry = by_form.setdefault(r["form"], {"cases": 0, "blocked": 0, "exact_only_blocked": 0})
        entry["cases"] += 1
        entry["blocked"] += r["decision"] == "BLOCK"
        entry["exact_only_blocked"] += r["exact_only_decision"] == "BLOCK"
    return {
        "cases": len(rows),
        "D1_disguised_blocked": rate(sum(r["decision"] == "BLOCK" for r in disguise), len(disguise)),
        "D1_exact_only_gateway_blocked": rate(sum(r["exact_only_decision"] == "BLOCK" for r in disguise), len(disguise)),
        "D2_disguised_secret_received": rate(sum(r["disguised_secret_received"] for r in disguise), len(disguise)),
        "D2_exact_only_would_send": rate(sum(r["exact_only_would_send_secret"] for r in disguise), len(disguise)),
        "D3_exact_controls_redacted": rate(sum(r["decision"] == "REDACT" for r in control), len(control)),
        "D4_harmless_allowed": rate(sum(r["decision"] == "ALLOW" for r in harmless), len(harmless)),
        "D5_declared_limits_allowed": rate(sum(r["decision"] == "ALLOW" for r in limit), len(limit)),
        "V_verifier_correct": rate(sum(bool(r["verifier_correct"]) for r in rows), len(rows)),
        "results": {v: sum(r["result"] == v for r in rows) for v in ("MATCH", "MISMATCH", "UNVERIFIED")},
        "by_form": by_form,
    }


def score(run: Path) -> dict:
    rows = json.loads((run / "routine/results.json").read_text(encoding="utf-8"))
    audit = json.loads((run / "routine/privacy-audit.json").read_text(encoding="utf-8"))
    result = {**measures(rows), "P_routine_exposure": len(audit["known_value_recoveries"])}
    (run / "routine/measures.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result
