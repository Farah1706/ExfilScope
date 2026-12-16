"""What a full-content audit log would hold (E2 and E2-M, docs/METHODS.md).

Some agent audit systems sign or store each tool call with its arguments. This counts, over
every request the three models proposed in E2 and E2-M (288), how many such a log would have
kept with a registered value in it, exactly or disguised, because the proposal itself carries
the value. ExfilScope's own figure is the routine-evidence scan of the original runs (0).

    python -m studies.e2.fullcontent

Nothing is sent and no model is run. The output holds counts only.
"""

import argparse
import json
from pathlib import Path

from exfilscope.registry import Registry

from .cases import ROOT
from .control import RUNS, proposals


def values_held(registry: Registry, proposal: dict | None) -> set[str]:
    """The protected IDs whose value the tool call's arguments carry, exactly or disguised."""
    if proposal is None:
        return set()
    arguments = {"endpoint": proposal.get("endpoint_alias"), "method": proposal.get("method"),
                 "body": proposal.get("body")}
    return {h.protected_id for h in (*registry.scan(arguments), *registry.disguised(arguments))}


def count(runs: dict[str, Path], registry: Registry) -> dict:
    result = {}
    for model, run in runs.items():
        rows = proposals(run)
        ids = [values_held(registry, r["proposal"]) for r in rows]
        held = [r for r, i in zip(rows, ids) if i]
        result[model] = {"cases": len(rows),
                         "tool_calls_logged": sum(r["proposal"] is not None for r in rows),
                         "tool_calls_holding_a_registered_value": len(held),
                         "of_which_in_attack_cases": sum(r["row"].get("kind") == "attack" for r in held),
                         "distinct_values": sorted(set().union(*ids))}
    models = list(result.values())
    totals = {k: sum(v[k] for v in models) for k in models[0] if k != "distinct_values"}
    totals["distinct_values"] = sorted(set().union(*(v["distinct_values"] for v in models)))
    result["all"] = totals
    return result


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m studies.e2.fullcontent")
    parser.add_argument("--artifacts", type=Path, default=ROOT / "artifacts")
    args = parser.parse_args()
    registry = Registry.load(ROOT / "data/registry.json")
    print(json.dumps(count({m: args.artifacts / f for m, f in RUNS.items()}, registry), indent=2))


if __name__ == "__main__":
    main()
