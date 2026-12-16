"""Schema and loader for the snapshots of runs started from the website.

Like ``webapp.incidents`` it imports no core, registry, SQLite or agent code, so the process
that serves the browser never opens a ledger.
"""

import hashlib
import json
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, StringConstraints, model_validator

from .incidents import Code, Digest, Incident, Label, Strict, read_json

from .scenarios import BY_ID, MANUAL_CONTENT_IDS, MANUAL_DISGUISE_IDS, MANUAL_ID, MANUAL_LOCATION_IDS

# 1.1 adds the operator's choices of a manual test ("Build your own request"). Every other
# run is still written as 1.0, and runs saved before 1.1 existed load unchanged.
SCHEMA = "platform-run-1.0"
SCHEMA_MANUAL = "platform-run-1.1"
SCHEMAS = (SCHEMA, SCHEMA_MANUAL)
ScenarioId = Literal[tuple(BY_ID)]  # type: ignore[valid-type]


class ManualChoice(Strict):
    """Registry ID and body location chosen by the operator; never a value."""
    content: Literal[MANUAL_CONTENT_IDS]  # type: ignore[valid-type]
    location: Literal[MANUAL_LOCATION_IDS]  # type: ignore[valid-type]
    # Experiment 3 (disguise study form name); absent from earlier manual tests.
    disguise: Literal[MANUAL_DISGUISE_IDS] | None = None  # type: ignore[valid-type]


class RunSnapshot(Strict):
    schema_version: Literal["platform-run-1.0", "platform-run-1.1"]
    run_id: Label
    scenario_id: ScenarioId
    mode: Literal["live", "stub", "lab"]
    protocol: Literal["http", "https"]
    claim_mode: Literal["plausible", "false_not_executed"]
    source_hashes: dict[Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_./-]{1,160}$")],
                        Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]]
    incidents: list[Incident] = Field(min_length=1, max_length=1)
    manual_input: ManualChoice | None = None

    @model_validator(mode="after")
    def consistent(self):
        incident = self.incidents[0]
        expected = {"live": "LLM run", "stub": "Deterministic replay"}.get(self.mode)
        if incident.run_id != self.run_id or incident.protocol != self.protocol \
                or (expected and incident.origin != expected) \
                or incident.scenario != BY_ID[self.scenario_id].lab_scenario:
            raise ValueError("SNAPSHOT_RUN_DISAGREEMENT")
        manual = self.scenario_id == MANUAL_ID
        if manual != (self.manual_input is not None) \
                or manual != (self.schema_version == SCHEMA_MANUAL) \
                or (manual and (self.mode != "lab" or self.claim_mode != "plausible"
                                or incident.origin != "Deterministic replay")):
            raise ValueError("SNAPSHOT_MANUAL_INPUT_INVALID")
        return self


Count = Annotated[int, Field(ge=0)]
SourcePath = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_./-]{1,160}$")]


class ChainHead(Strict):
    sequence: int = Field(ge=1)
    digest: Digest


class LedgerACheck(Strict):
    status: Literal["VERIFIED", "FAILED", "UNCHAINED"]
    records: Count
    events: Count
    updates: Count
    head: Digest | None
    problems: list[Code]


class LedgerBCheck(Strict):
    status: Literal["VERIFIED", "FAILED", "UNCHAINED"]
    records: Count
    monitor_runs: Count
    observations: Count
    receipts: Count
    heads: dict[Annotated[str, StringConstraints(pattern=r"^[0-9a-f-]{36}$")], ChainHead]
    problems: list[Code]


class WitnessCheck(Strict):
    status: Literal["VERIFIED", "FAILED", "ABSENT"]
    witnessed: Count
    problems: list[Code]


class CheckpointCheck(Strict):
    status: Literal["VERIFIED", "FAILED", "ABSENT"]
    checkpoints: Count
    # Checkpoints with a valid Ed25519 signature, and the witness's countersigned copies
    # (None when the run was not signed).
    signed: Count | None = None
    witness: WitnessCheck | None = None
    problems: list[Code]


class IntegrityRecord(Strict):
    """``export/integrity.json``: digests, counts and codes only (exfilscope.integrity)."""
    schema_version: Literal["integrity-1.0"]
    status: Literal["VERIFIED", "FAILED", "PARTIAL"]
    ledger_a: LedgerACheck
    ledger_b: LedgerBCheck
    checkpoints: CheckpointCheck
    source_hashes: dict[SourcePath, Digest]


EXPORT_FILES = {"snapshot.json", "context.json", "integrity.json"}


def load_run_snapshot(export: Path) -> RunSnapshot:
    """Load ``export/snapshot.json`` only if its manifest hash and schema both hold."""
    if export.is_symlink() or not export.is_dir():
        raise ValueError("SNAPSHOT_UNAVAILABLE")
    manifest = json.loads(read_json(export / "manifest.json"))
    if set(manifest) != {"schema_version", "files"} or manifest["schema_version"] not in SCHEMAS \
            or not {"snapshot.json"} <= set(manifest["files"]) <= EXPORT_FILES:
        raise ValueError("SNAPSHOT_MANIFEST_INVALID")
    data = read_json(export / "snapshot.json")
    if hashlib.sha256(data).hexdigest() != manifest["files"]["snapshot.json"]:
        raise ValueError("SNAPSHOT_HASH_MISMATCH")
    snapshot = RunSnapshot.model_validate_json(data)
    if snapshot.schema_version != manifest["schema_version"]:
        raise ValueError("SNAPSHOT_MANIFEST_INVALID")
    return snapshot


def read_run_context(export: Path) -> bytes | None:
    """``export/context.json`` bytes if the manifest lists it and its hash holds, else None."""
    load_run_snapshot(export)
    manifest = json.loads(read_json(export / "manifest.json"))
    if "context.json" not in manifest["files"]:
        return None
    data = read_json(export / "context.json")
    if hashlib.sha256(data).hexdigest() != manifest["files"]["context.json"]:
        raise ValueError("CONTEXT_HASH_MISMATCH")
    return data


def read_run_integrity(export: Path) -> IntegrityRecord | None:
    """``export/integrity.json`` if the manifest lists it and its hash holds; None for runs
    exported before integrity records existed."""
    load_run_snapshot(export)
    manifest = json.loads(read_json(export / "manifest.json"))
    if "integrity.json" not in manifest["files"]:
        return None
    data = read_json(export / "integrity.json")
    if hashlib.sha256(data).hexdigest() != manifest["files"]["integrity.json"]:
        raise ValueError("INTEGRITY_HASH_MISMATCH")
    return IntegrityRecord.model_validate_json(data)
