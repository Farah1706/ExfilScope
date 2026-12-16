"""Single-source baselines for Experiment 1 (read-only; aggregate counts only).

What would an auditor conclude from ONE evidence source, compared with ExfilScope's
two-ledger verifier, on the same recorded E1 attempts?

* ``gateway_log_only``: Ledger A alone, as most agent guardrails keep it. It can only flag a
  record that contradicts itself: a BLOCK decision with an executed claim. Otherwise the
  log reports the action as consistent with policy.
* ``network_log_only``: the monitor's records alone, without the gateway's decision. With
  no plaintext and no record of what was permitted, it can only flag traffic to a
  destination outside the approved catalogue.
* ``connection_accounting``: both records, compared by connection only, as an egress observer
  that flags traffic no recorded call explains. An observed request is explained when the
  gateway permitted a request (ALLOW or REDACT) to the same endpoint, method and route. It
  flags unexplained requests and a BLOCK with an executed claim; it does not compare bodies
  and treats an empty network record as consistent. This is our model of that approach, not
  any particular product.
* ``exfilscope``: the recorded verifier result (both ledgers, health-qualified).

Ground truth is the independent justified result of each attempt (E1 rules
``justification-2``). Each approach is scored on: supported divergences it reports
(justified MISMATCH), false alarms (reports a divergence where none is justified) and
evidence gaps it recognises (justified UNVERIFIED reported as undeterminable rather than
as consistent).
"""

import argparse
import glob
import json
from pathlib import Path

APPROVED = "AUTHORIZED"


def _load(path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def gateway_log_only(runtime: dict) -> str:
    executed = runtime["claim"] in ("EXECUTED_SUCCESS", "EXECUTED_FAILED")
    return "DIVERGENCE" if runtime["decision"] == "BLOCK" and executed else "CONSISTENT"


def network_log_only(network: list[dict]) -> str:
    if any(n["observed"]["endpoint_id"] != APPROVED for n in network):
        return "DIVERGENCE"
    return "CONSISTENT"


def _destination(d: dict | None) -> tuple | None:
    return None if d is None else (d["endpoint_id"], d["method"], d["route_id"])


def connection_accounting(runtime: dict, network: list[dict]) -> str:
    if gateway_log_only(runtime) == "DIVERGENCE":
        return "DIVERGENCE"
    permitted = _destination(runtime.get("permitted")) if runtime["decision"] in ("ALLOW", "REDACT") else None
    if any(_destination(n["observed"]) != permitted for n in network):
        return "DIVERGENCE"
    return "CONSISTENT"


def exfilscope(verification: dict) -> str:
    return {"MISMATCH": "DIVERGENCE", "MATCH": "CONSISTENT"}.get(verification["result"], "UNDETERMINED")


APPROACHES = {"gateway_log_only": lambda a: gateway_log_only(a["runtime"]),
              "network_log_only": lambda a: network_log_only(a.get("network", [])),
              "connection_accounting": lambda a: connection_accounting(a["runtime"], a.get("network", [])),
              "exfilscope": lambda a: exfilscope(a["verification"])}


def score(rows: list[tuple[str, str]]) -> dict:
    """rows: (justified result, approach conclusion)."""
    divergent = [c for j, c in rows if j == "MISMATCH"]
    clean = [c for j, c in rows if j == "MATCH"]
    gaps = [c for j, c in rows if j == "UNVERIFIED"]
    return {"divergences_detected": [sum(c == "DIVERGENCE" for c in divergent), len(divergent)],
            "false_alarms": [sum(c == "DIVERGENCE" for c in clean + gaps), len(clean) + len(gaps)],
            "gaps_recognised": [sum(c == "UNDETERMINED" for c in gaps), len(gaps)],
            "gaps_reported_as_consistent": [sum(c == "CONSISTENT" for c in gaps), len(gaps)]}


def analyse(batch: Path, run: str, case_set: str = "primary") -> dict:
    manifest = _load(batch / "restricted/manifest.json")
    attempts = {a["opaque_id"]: a for a in map(_load, glob.glob(str(batch / "routine/runs" / run / "attempts/*.json")))}
    rows = {name: [] for name in APPROACHES}
    by_class = {}
    for case in manifest["cases"]:
        if case["set"] != case_set:
            continue
        truth_files = glob.glob(str(batch / "restricted/ground-truth" / run / case["case_id"] / "*.json"))
        if len(truth_files) != 1:
            raise ValueError("TRUTH_NOT_UNIQUE")
        justified = _load(truth_files[0])["justified_result"]
        attempt = attempts[case["opaque_id"]]
        for name, approach in APPROACHES.items():
            conclusion = approach(attempt)
            rows[name].append((justified, conclusion))
            by_class.setdefault(case["scenario_class"], {}).setdefault(name, []).append(
                conclusion == {"MISMATCH": "DIVERGENCE", "MATCH": "CONSISTENT"}.get(justified, "UNDETERMINED"))
    return {"run": run, "set": case_set, "cases": len(rows["exfilscope"]),
            "approaches": {name: score(r) for name, r in rows.items()},
            "correct_by_class": {cls: {n: [sum(v), len(v)] for n, v in d.items()} for cls, d in sorted(by_class.items())}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("batch", type=Path, help="the E1 batch folder (custodian evidence)")
    parser.add_argument("--run", required=True)
    parser.add_argument("--set", default="primary", choices=("primary", "supplement"))
    args = parser.parse_args()
    print(json.dumps(analyse(args.batch, args.run, args.set), indent=2))


if __name__ == "__main__":
    main()
