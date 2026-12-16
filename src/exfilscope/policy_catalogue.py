"""The policy catalogue: all three gateway policies in one file (``policies.json``).

``lab-policy-2`` is loaded from here by the lab harness. ``example-policy-2`` is kept identical
to ``data/policy.json``, which the standalone gateway and Docker read. ``research-policy-1``
is a reference copy of the frozen ``exfilscope.research.cases.POLICY``; nothing loads it from
here. tests/test_policy_catalogue.py checks every one of these relationships.
"""

import json
from pathlib import Path

from .policy import GatewayPolicy

CATALOGUE = Path(__file__).with_name("policies.json")
SCHEMA = "policy-catalogue-1"


def entries(path: Path = CATALOGUE) -> dict[str, dict]:
    """Catalogue entries by version name, after structural checks."""
    data = json.loads(path.read_bytes())
    if data.get("schema_version") != SCHEMA or not isinstance(data.get("policies"), list):
        raise ValueError("POLICY_CATALOGUE_INVALID")
    found = {}
    for entry in data["policies"]:
        version = entry.get("version")
        if version in found or entry.get("policy", {}).get("version") != version:
            raise ValueError("POLICY_CATALOGUE_INVALID")
        found[version] = entry
    return found


def catalogue_policy(version: str, path: Path = CATALOGUE) -> GatewayPolicy:
    """The named policy from the catalogue, validated by the same strict model as any policy."""
    entry = entries(path).get(version)
    if entry is None:
        raise KeyError("POLICY_NOT_IN_CATALOGUE")
    return GatewayPolicy.model_validate_json(json.dumps(entry["policy"]))
