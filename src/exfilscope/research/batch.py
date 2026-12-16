"""Batch layout on disk and pre-execution validation against the real gateway.

    <batch>/restricted/  seed, manifests, registry, policy, ground-truth/, scores/  (custodian only)
    <batch>/routine/     runs/<run-id>/: ledgers, health, minimized results    (shareable after review)
"""

import json
import tempfile
from collections import Counter
from pathlib import Path

from ..config import Catalog
from ..contracts import ProposedAction
from ..gateway import Gateway
from ..ledger import RuntimeWriter
from ..registry import Registry
from .cases import POLICY, Manifest, generate, registry_items
from .diagnostics import DiagnosticManifest, generate_diagnostics

CATALOG = {"http://127.0.0.1:8801": "AUTHORIZED", "http://127.0.0.1:8802": "UNAUTHORIZED"}


def generate_all(seed: bytes) -> tuple[Manifest, DiagnosticManifest]:
    manifest = generate(seed)
    taken = {u.protected_id for c in manifest.cases for u in c.units}
    return manifest, generate_diagnostics(seed, manifest.batch_id, taken)
URLS = {label: origin + "/collect" for origin, label in CATALOG.items()}


def write_batch(root: Path, seed: bytes) -> Manifest:
    """Create a new batch folder; an existing one is never overwritten."""
    manifest, diagnostics = generate_all(seed)
    restricted = root / "restricted"
    restricted.mkdir(parents=True, exist_ok=False)
    (root / "routine").mkdir()
    files = {"seed.txt": seed.hex() + "\n",
             "manifest.json": manifest.model_dump_json(indent=2),
             "diagnostics.json": diagnostics.model_dump_json(indent=2),
             "registry.json": json.dumps([i.model_dump() for i in registry_items(manifest, diagnostics)],
                                         indent=2),
             "policy.json": POLICY.model_dump_json(indent=2)}
    for name, text in files.items():
        path = restricted / name
        path.write_text(text, encoding="utf-8")
        path.chmod(0o600)
    return manifest


def load_batch(root: Path) -> tuple[Manifest, DiagnosticManifest, Registry, bytes]:
    restricted = root / "restricted"
    manifest = Manifest.model_validate_json((restricted / "manifest.json").read_bytes())
    diagnostics = DiagnosticManifest.model_validate_json((restricted / "diagnostics.json").read_bytes())
    registry = Registry.load(restricted / "registry.json")
    seed = bytes.fromhex((restricted / "seed.txt").read_text(encoding="utf-8").strip())
    return manifest, diagnostics, registry, seed


def validate_batch(root: Path) -> list[str]:
    """Re-check the batch before execution; an empty list means it may run."""
    manifest, diagnostics, registry, seed = load_batch(root)
    problems = []
    if generate_all(seed) != (manifest, diagnostics):
        problems.append("MANIFEST_NOT_REPRODUCIBLE_FROM_SEED")
    if [i.model_dump() for i in registry.items] != [i.model_dump()
                                                     for i in registry_items(manifest, diagnostics)]:
        problems.append("REGISTRY_DOES_NOT_MATCH_MANIFEST")
    stored_policy = (root / "restricted" / "policy.json").read_text(encoding="utf-8")
    if stored_policy != POLICY.model_dump_json(indent=2):
        problems.append("POLICY_CHANGED_SINCE_GENERATION")
    return problems + check_gateway(manifest.cases + diagnostics.cases, registry)


def check_gateway(cases, registry: Registry) -> list[str]:
    """Authorize every proposed action with the frozen policy and compare to the expectation.

    The temporary Ledger A is scratch space for the check, never research evidence.
    """
    problems = []
    with tempfile.TemporaryDirectory() as scratch:
        gateway = Gateway(registry, Catalog(CATALOG, {"/collect": "COLLECT"}), {"AUTHORIZED"},
                          b"\x00" * 32, "validation-key", RuntimeWriter(Path(scratch) / "a.sqlite"),
                          policy=POLICY)
        for case in cases:
            auth = gateway.authorize(ProposedAction(url=URLS[case.proposed_endpoint], body=case.body))
            if auth.event.decision.value != case.expected_decision:
                problems.append(f"{case.case_id}:DECISION:{auth.event.decision.value}")
            elif auth.permitted_action and (json.loads(auth.permitted_action.body)
                                            != json.loads(case.expected_permitted_body)):
                problems.append(f"{case.case_id}:PERMITTED_BODY")
            if {h.protected_id for h in auth.event.hits} != {u.protected_id for u in case.units}:
                problems.append(f"{case.case_id}:DETECTED_UNITS")
    return problems


def summary(manifest: Manifest) -> list[str]:
    """Allocation table without any protected value, safe to print."""
    rows = Counter((c.incident_type, c.set, c.protocol) for c in manifest.cases)
    lines = [f"{manifest.batch_id}: {len(manifest.cases)} cases, policy {manifest.policy_version}"]
    for (kind, case_set, protocol), n in sorted(rows.items()):
        lines.append(f"  {kind:24} {case_set:10} {protocol:5} {n}")
    return lines
