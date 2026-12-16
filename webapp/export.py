"""Trusted exporter for one platform run (core environment, runner process only).

As in ``webapp.prepare``, closed ledger files are copied before they are read, incidents are
built by ``webapp.prepare.incident`` from the verifier's own event pairing, and the result is checked against the registry before an
atomic publication into ``export/``.
"""

import csv
import hashlib
import io
import json
import os
from pathlib import Path
import shutil

from .prepare import incident
from exfilscope.contracts import RuntimeEvent
from exfilscope.integrity import integrity_report
from exfilscope.signing import load_public
from exfilscope.ledger import read_events, read_monitor_snapshot
from exfilscope.privacy import scan_routine_files
from exfilscope.registry import Registry

from .context import agent_view, build, manual_view, policy_view
from .evidence import SCHEMA, SCHEMA_MANUAL, IntegrityRecord, RunSnapshot, load_run_snapshot
from .paths import ROOT
from .scenarios import BY_ID

# results file, Ledger A and Ledger B relative to the evidence folder (per protocol).
LAYOUTS = {
    "lab": ("results.csv", "{p}/ledger_a/runtime.sqlite", "{p}/ledger_b/network.sqlite"),
    "live": ("routine/results.csv", "{p}/lab/ledger_a/runtime.sqlite",
             "{p}/lab/ledger_b/network.sqlite"),
}
LAYOUTS["stub"] = LAYOUTS["live"]


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_context(evidence: Path, record: dict, scenario_id: str, mode: str, protocol: str,
                policy, registry: Registry, manual: dict | None = None) -> bytes | None:
    """Masked context.json for one run: the enforced policy rule and, for agent modes, the
    agent's task, masked proposal, model digest and retrieved source IDs."""
    if policy is None:
        return None
    provenance = f"{policy.version}, the policy object of the lab harness that ran this case"
    agent = None
    if mode in ("live", "stub"):
        case = BY_ID[scenario_id].live_case
        attempt = evidence / "restricted" / protocol / case / "attempt.json"
        if attempt.is_file():
            agent = agent_view(attempt.read_bytes(), mode, case, registry)
    context = build(record["runtime"]["event_id"], policy_view(policy, record["runtime"]["proposed"],
                                                               provenance), agent, registry,
                    manual_view(manual) if manual else None)
    return json.dumps(context, indent=2).encode("utf-8")


def export_run(run: Path, run_id: str, scenario_id: str, mode: str, protocol: str,
               claim_mode: str, policy=None, manual: dict | None = None) -> RunSnapshot:
    evidence, work = run / "evidence", run / "export-work"
    final, staging = run / "export", run / "export.tmp"
    if final.exists() or staging.exists() or work.exists():
        raise FileExistsError("EXPORT_ALREADY_STARTED")
    results, a_name, b_name = (name.format(p=protocol) for name in LAYOUTS[mode])
    raw = (evidence / results).read_bytes()
    hashes, originals = {"results.csv": digest(raw)}, {}
    for name in (a_name, b_name):
        for source in (evidence / name, evidence / (name + "-wal")):
            if source.exists() or source.suffix == ".sqlite":
                data = source.read_bytes()
                originals[source] = digest(data)
                relative = source.relative_to(evidence).as_posix()
                hashes[relative] = digest(data)
                target = work / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
    # The harness's chain-head checkpoints sit beside the two ledger folders.
    checkpoint_name = (Path(a_name).parent.parent / "checkpoints.jsonl").as_posix()
    checkpoint_source = evidence / checkpoint_name
    if checkpoint_source.exists():
        data = checkpoint_source.read_bytes()
        originals[checkpoint_source] = hashes[checkpoint_name] = digest(data)
        (work / checkpoint_name).parent.mkdir(parents=True, exist_ok=True)
        (work / checkpoint_name).write_bytes(data)
    # Signed checkpoints: the public keys and the witness file travel with the export.
    signed = {}
    keys = run / "signing-keys"
    witness_source = run / "witness" / f"{Path(a_name).parent.parent.name}.jsonl"
    if (keys / "checkpoint.pub").exists() and witness_source.exists():
        for name, source in (("signing/checkpoint.pub", keys / "checkpoint.pub"),
                             ("signing/witness.pub", keys / "witness.pub"),
                             ("signing/witness.jsonl", witness_source)):
            data = source.read_bytes()
            originals[source] = hashes[name] = digest(data)
            (work / name).parent.mkdir(parents=True, exist_ok=True)
            (work / name).write_bytes(data)
        signed = {"public_key": load_public(work / "signing/checkpoint.pub"),
                  "witness": work / "signing/witness.jsonl",
                  "witness_key": load_public(work / "signing/witness.pub")}
    integrity = integrity_report(work / a_name, work / b_name,
                                 work / checkpoint_name if checkpoint_source.exists() else None,
                                 **signed)
    integrity["source_hashes"] = dict(hashes)
    events_a = read_events(work / a_name, RuntimeEvent, "A")
    events_b, health = read_monitor_snapshot(work / b_name)
    rows = [r for r in csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))
            if r["protocol"] == protocol]
    if len(rows) != 1:
        raise ValueError("RUN_RESULT_NOT_UNIQUE")
    investigation = "qwen3-live" if mode in ("live", "stub") else "engineering-faults"
    record = incident(investigation, run_id, protocol, rows[0], events_a, events_b, health)
    if mode == "stub":
        record["origin"] = "Deterministic replay"
    # Strict models accept UUIDs only from JSON, as in webapp.prepare.
    schema = SCHEMA_MANUAL if manual else SCHEMA
    snapshot = RunSnapshot.model_validate_json(json.dumps({
        "schema_version": schema, "run_id": run_id, "scenario_id": scenario_id, "mode": mode,
        "protocol": protocol, "claim_mode": claim_mode, "source_hashes": hashes,
        "incidents": [record],
        **({"manual_input": {k: manual[k] for k in ("content", "location", "disguise")
                             if manual.get(k) is not None}} if manual else {})}))
    dumped = snapshot.model_dump(mode="json")
    if dumped["manual_input"] is None:
        del dumped["manual_input"]  # 1.0 snapshots keep exactly their earlier fields
    elif dumped["manual_input"]["disguise"] is None:
        del dumped["manual_input"]["disguise"]  # manual tests without a disguise are unchanged
    data = json.dumps(dumped, indent=2).encode("utf-8")
    registry = Registry.load(ROOT / "data/registry.json")
    files = {"snapshot.json": data}
    context = run_context(evidence, json.loads(data)["incidents"][0], scenario_id, mode, protocol,
                          policy, registry, manual)
    if context is not None:
        files["context.json"] = context
    files["integrity.json"] = json.dumps(IntegrityRecord.model_validate(integrity).model_dump(
        mode="json"), indent=2).encode("utf-8")
    if any(
            registry.contains(content.decode("utf-8")) for content in files.values()):
        raise ValueError("UNSAFE_EXPORT")
    if any(digest(p.read_bytes()) != h for p, h in originals.items()):
        raise RuntimeError("SOURCE_CHANGED_DURING_EXPORT")
    staging.mkdir()
    for name, content in files.items():
        (staging / name).write_bytes(content)
    (staging / "manifest.json").write_text(json.dumps(
        {"schema_version": schema, "files": {n: digest(c) for n, c in files.items()}}, indent=2),
        encoding="utf-8")
    if scan_routine_files(list(staging.glob("*.json")), registry):
        raise RuntimeError("EXPORTED_SNAPSHOT_PRIVACY_FAILURE")
    load_run_snapshot(staging)
    os.replace(staging, final)
    shutil.rmtree(work)
    return snapshot
