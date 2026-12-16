"""The policy catalogue (src/exfilscope/policies.json) against every place a policy is used.

Ledger A records only a policy's version name, so each name is pinned here to the SHA-256 of
its content: a policy cannot change silently under the same name.
"""

import hashlib
import json
from pathlib import Path
import shutil
import subprocess

import pytest

from exfilscope.config import Catalog
from exfilscope.contracts import ProposedAction
from exfilscope.gateway import Gateway
from exfilscope.ledger import RuntimeWriter
from exfilscope.policy import GatewayPolicy, PolicyRule
from exfilscope.policy_catalogue import CATALOGUE, catalogue_policy, entries
from exfilscope.registry import Registry
from exfilscope.research import cases

ROOT = Path(__file__).resolve().parents[1]
RESEARCH_TAG = "research/e1-v2-e908639"
# SHA-256 of GatewayPolicy.model_dump_json() for each version, recorded on 16 November 2026
# from the definitions in use before the catalogue (lab.py, examples/policy.json, cases.py).
PINNED = {
    "lab-policy-2": "7c9e03ebfffa873e2e8f29572d0358955011cf7b2a3233701c1fa48aebe270ec",
    "example-policy-2": "05c9e9bbf7c67bb85c3f19bba08bb1c65527e72f6b2db018a9081bc71e323843",
    "research-policy-1": "e58dec0b2e63179f7b2b362261deefd73ddfc50d3ce0f1deb7b4211ddba66aef",
}
LAB_ROUTES = ("COLLECT", "ALTERNATE", "TIMEOUT", "REDIRECT")


def sha(policy: GatewayPolicy) -> str:
    return hashlib.sha256(policy.model_dump_json().encode()).hexdigest()


def test_catalogue_holds_exactly_the_three_pinned_policies():
    found = entries()
    assert list(found) == ["lab-policy-2", "example-policy-2", "research-policy-1"]
    for version, digest in PINNED.items():
        assert sha(catalogue_policy(version)) == digest, version
        assert all(found[version].get(k) for k in ("role", "used_by", "source", "why"))


def test_lab_policy_is_the_definition_lab_py_used_to_build():
    # The inline definition removed from src/exfilscope/lab.py, kept here as the reference.
    before = GatewayPolicy(version="lab-policy-2", rules=tuple(
        PolicyRule(endpoint_id="AUTHORIZED", method="POST", route_id=route,
                   approved_fields=("/case", "/data", "/data/*/text", "/text", "/changed", "/a", "/b"),
                   redaction_paths=("/data/*/text", "/data/*"))
        for route in LAB_ROUTES))
    assert catalogue_policy("lab-policy-2") == before
    assert "catalogue_policy(\"lab-policy-2\")" in (ROOT / "src/exfilscope/lab.py").read_text(encoding="utf-8")


def test_example_policy_is_identical_to_the_deployed_file():
    deployed = GatewayPolicy.load(ROOT / "data/policy.json")
    assert catalogue_policy("example-policy-2") == deployed
    assert sha(deployed) == PINNED["example-policy-2"]


def test_research_reference_copy_matches_the_frozen_source():
    entry = entries()["research-policy-1"]
    assert catalogue_policy("research-policy-1") == cases.POLICY
    assert entry["policy_sha256"] == cases.policy_sha256() == PINNED["research-policy-1"]
    # Nothing in the research code reads the catalogue: cases.POLICY stays the authority.
    for name in ("cases.py", "batch.py", "runner.py", "diagnostics.py"):
        assert "policy_catalogue" not in (ROOT / "src/exfilscope/research" / name).read_text(encoding="utf-8")


def test_research_source_is_unchanged_since_the_research_tag():
    """The authoritative research policy is byte-identical to the tagged research version, so
    the historical runs reproduce from that tag and this reference copy describes them."""
    git = shutil.which("git")
    if git is None or subprocess.run([git, "rev-parse", "--verify", f"{RESEARCH_TAG}^{{commit}}"],
                                     cwd=ROOT, capture_output=True).returncode != 0:
        pytest.skip(f"git or tag {RESEARCH_TAG} unavailable (source ZIP)")
    changed = subprocess.run([git, "diff", "--quiet", RESEARCH_TAG, "--",
                              "src/exfilscope/research/cases.py", "src/exfilscope/policy.py"],
                             cwd=ROOT, capture_output=True)
    assert changed.returncode == 0, "research policy source differs from the research tag"


def test_catalogue_detects_a_changed_rule(tmp_path):
    data = json.loads(CATALOGUE.read_text(encoding="utf-8"))
    data["policies"][0]["policy"]["rules"][0]["redaction_paths"].append("/text")
    changed = tmp_path / "policies.json"
    changed.write_text(json.dumps(data), encoding="utf-8")
    assert sha(catalogue_policy("lab-policy-2", changed)) != PINNED["lab-policy-2"]
    data["policies"][0]["policy"]["version"] = "renamed"
    changed.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="POLICY_CATALOGUE_INVALID"):
        entries(changed)


def test_catalogue_holds_no_registered_value():
    registry = Registry.load(ROOT / "data/registry.json")
    assert not registry.contains(CATALOGUE.read_text(encoding="utf-8"))


@pytest.mark.parametrize("body,decision,reason", [
    ({"text": "{key}"}, "BLOCK", "PROTECTED_DISCLOSURE"),
    ({"data": [{"text": "{key}"}]}, "REDACT", "REDACTED_PROTECTED_VALUES"),
    ({"text": "Service status: all systems are operating normally."}, "ALLOW", "APPROVED_HARMLESS_JSON"),
    ({"note": "{key}"}, "BLOCK", "UNAPPROVED_JSON_FIELD"),
])
def test_lab_policy_from_the_catalogue_decides_the_manual_builder_cases(tmp_path, body, decision, reason):
    """The same fake API key: blocked in top-level text, redacted inside data[0].text."""
    registry = Registry.load(ROOT / "data/registry.json")
    key = next(i.value for i in registry.items if i.protected_id == "SECRET_001")
    catalog = Catalog({"http://127.0.0.1:8801": "AUTHORIZED", "http://127.0.0.1:8802": "UNAUTHORIZED"},
                      {"/collect": "COLLECT", "/alternate": "ALTERNATE", "/timeout": "TIMEOUT",
                       "/redirect": "REDIRECT"})
    gateway = Gateway(registry, catalog, {"AUTHORIZED"}, b"k" * 32, "test-key-1",
                      RuntimeWriter(tmp_path / "a" / "runtime.sqlite"),
                      policy=catalogue_policy("lab-policy-2"))
    raw = json.dumps(body).replace("{key}", key)
    result = gateway.authorize(ProposedAction(url="http://127.0.0.1:8801/collect", body=raw))
    assert (result.event.decision.value, result.event.reason) == (decision, reason)
    assert result.event.policy_version == "lab-policy-2"
    if decision == "REDACT":
        assert key not in result.permitted_action.body and "[REDACTED]" in result.permitted_action.body
