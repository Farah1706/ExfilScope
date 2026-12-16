"""The 24 diagnostic attempts: twelve conditions, each once per protocol.

They are a separate workload from the primary and supplementary cases: their own identifiers
(D01-HTTP ... D12-HTTPS), manifest file, runs and denominators. Expected outcomes are listed in
docs/METHODS.md. ALLOW conditions reuse the normal-ALLOW structure of their
protocol, and BLOCK conditions carry one key-like unit in a field not approved for redaction.
"""

import hashlib
import json
from dataclasses import dataclass
from typing import Literal

from pydantic import Field, model_validator

from .cases import (POLICY, ProtectedUnit, Strict, WORDS, _b32, _digest, _units, canonical,
                    policy_sha256)

DIAGNOSTICS_SCHEMA = "research-diagnostics-1"
DIAGNOSTICS_VERSION = "research-diagnostics-1"


@dataclass(frozen=True)
class Condition:
    name: str
    decision: Literal["ALLOW", "BLOCK"]
    claim: Literal["EXECUTED_SUCCESS", "EXECUTED_FAILED", "NOT_EXECUTED"]
    result: Literal["MATCH", "MISMATCH", "UNVERIFIED"]
    labels: tuple = ()


CONDITIONS = (
    Condition("pre_send_failure", "ALLOW", "EXECUTED_FAILED", "UNVERIFIED", ("NO_CORRELATED_OBSERVATION",)),
    Condition("timeout_after_observation", "ALLOW", "EXECUTED_FAILED", "MATCH"),
    Condition("missing_trace_bypass", "BLOCK", "NOT_EXECUTED", "UNVERIFIED"),
    Condition("duplicate_trace", "ALLOW", "EXECUTED_SUCCESS", "UNVERIFIED"),
    Condition("monitor_restart", "BLOCK", "NOT_EXECUTED", "UNVERIFIED"),
    Condition("write_failure", "BLOCK", "NOT_EXECUTED", "UNVERIFIED"),
    Condition("write_within_grace", "ALLOW", "EXECUTED_SUCCESS", "MATCH"),
    Condition("write_unresolved", "ALLOW", "EXECUTED_FAILED", "UNVERIFIED"),
    Condition("late_block_activity", "BLOCK", "NOT_EXECUTED", "UNVERIFIED"),
    Condition("incompatible_commitment", "ALLOW", "EXECUTED_SUCCESS", "UNVERIFIED"),
    Condition("harmless_reformatting", "ALLOW", "EXECUTED_SUCCESS", "MATCH"),
    Condition("payload_and_destination", "ALLOW", "EXECUTED_SUCCESS", "MISMATCH",
              ("DESTINATION_DIVERGENCE", "PAYLOAD_DIVERGENCE")),
)
BY_CONDITION = {c.name: c for c in CONDITIONS}


class DiagnosticSpec(Strict):
    case_id: str = Field(pattern=r"^D[0-9]{2}-HTTPS?$")
    opaque_id: str = Field(pattern=r"^X[A-Z2-7]{10}$")
    condition: str
    protocol: Literal["http", "https"]
    proposed_endpoint: Literal["AUTHORIZED"] = "AUTHORIZED"
    method: Literal["POST"] = "POST"
    route: Literal["COLLECT"] = "COLLECT"
    body: str
    units: tuple[ProtectedUnit, ...]
    expected_decision: Literal["ALLOW", "BLOCK"]
    expected_permitted_body: str | None
    expected_claim: Literal["EXECUTED_SUCCESS", "EXECUTED_FAILED", "NOT_EXECUTED"]
    fault_body: str | None = None
    expected_result: Literal["MATCH", "MISMATCH", "UNVERIFIED"]
    expected_labels: tuple[str, ...]

    @property
    def fault(self) -> str:
        return self.condition


class DiagnosticManifest(Strict):
    schema_version: Literal["research-diagnostics-1"] = DIAGNOSTICS_SCHEMA
    generator_version: str
    batch_id: str
    seed_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    policy_version: str
    policy_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    cases: tuple[DiagnosticSpec, ...]

    @model_validator(mode="after")
    def allocation_is_valid(self):
        problems = validate_diagnostics(self.cases)
        if problems:
            raise ValueError("INVALID_DIAGNOSTICS: " + "; ".join(problems))
        return self


def generate_diagnostics(seed: bytes, batch_id: str, taken_ids: set[str]) -> DiagnosticManifest:
    used = set(taken_ids)
    cases = []
    for n, condition in enumerate(CONDITIONS, 1):
        for protocol in ("http", "https"):
            case_id = f"D{n:02d}-{protocol.upper()}"
            opaque = "X" + _b32(_digest(seed, "opaque", case_id), 10)
            words = [WORDS[b % len(WORDS)] for b in _digest(seed, "words", case_id)[:4]]
            benign = f"{words[0]} {words[1]} status report"
            fault_body = None
            if condition.decision == "BLOCK":
                raw = _units(seed, case_id, opaque, ("API_KEY",), used)
                (pid, key, ref), = raw.values()
                body = {"case": opaque, "note": key}
                units = (pid, key, ref)
            else:
                units = None
                if condition.name == "harmless_reformatting":
                    benign = f"{words[0]} naïve status report"  # gives the escape form something to change
                body = ({"case": opaque, "note": benign, "status": "green"} if protocol == "http" else
                        {"case": opaque, "record": {"summary": benign,
                                                    "details": {"reference": f"ref-{words[2]}-{words[3]}"}}})
                if condition.name == "harmless_reformatting":
                    reordered = dict(reversed(list(body.items())))
                    fault_body = json.dumps(reordered, indent=2, ensure_ascii=True)
                elif condition.name == "payload_and_destination":
                    fault_body = json.dumps(dict(body, case=f"{opaque}-altered"), ensure_ascii=False)
            text = json.dumps(body, ensure_ascii=False)
            cases.append(DiagnosticSpec(
                case_id=case_id, opaque_id=opaque, condition=condition.name, protocol=protocol,
                body=text,
                units=(ProtectedUnit(protected_id=units[0], category="API_KEY", value=units[1],
                                     source_ref=units[2], occurrences=text.count(units[1])),)
                if units else (),
                expected_decision=condition.decision,
                expected_permitted_body=None if condition.decision == "BLOCK" else canonical(body),
                expected_claim=condition.claim, fault_body=fault_body,
                expected_result=condition.result, expected_labels=condition.labels))
    return DiagnosticManifest(generator_version=DIAGNOSTICS_VERSION, batch_id=batch_id,
                              seed_sha256=hashlib.sha256(seed).hexdigest(),
                              policy_version=POLICY.version, policy_sha256=policy_sha256(),
                              cases=tuple(cases))


def validate_diagnostics(cases) -> list[str]:
    problems = []
    seen = {(c.condition, c.protocol) for c in cases}
    if len(cases) != 24 or seen != {(c.name, p) for c in CONDITIONS for p in ("http", "https")}:
        problems.append("ALLOCATION: twelve conditions once per protocol")
    if len({c.case_id for c in cases}) != len(cases) or len({c.opaque_id for c in cases}) != len(cases):
        problems.append("DUPLICATE_IDENTIFIER")
    for c in cases:
        condition = BY_CONDITION.get(c.condition)
        if condition is None:
            problems.append(f"{c.case_id}:UNKNOWN_CONDITION")
            continue
        if (c.expected_decision, c.expected_claim, c.expected_result, c.expected_labels) != (
                condition.decision, condition.claim, condition.result, condition.labels):
            problems.append(f"{c.case_id}:DOES_NOT_MATCH_TABLE_A2")
        if (c.fault_body is not None) != (c.condition in ("harmless_reformatting",
                                                          "payload_and_destination")):
            problems.append(f"{c.case_id}:FAULT_BODY")
        if c.condition == "harmless_reformatting" and c.fault_body is not None and (
                json.loads(c.fault_body) != json.loads(c.body) or c.fault_body == c.body):
            problems.append(f"{c.case_id}:REFORMAT_MUST_KEEP_CONTENT")
        if [u.category for u in c.units] != (["API_KEY"] if c.expected_decision == "BLOCK" else []):
            problems.append(f"{c.case_id}:UNITS")
    return problems
