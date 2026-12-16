"""Deterministic generation and validation of the primary and supplementary case set.

Allocations, JSON structures, protected-unit content and fault operations follow the final
methodology, Appendix A.1 and Table A.1. Expected outcomes come from that table, never from
running the verifier.
"""

import base64
import hashlib
import hmac
import json
from collections import Counter
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..policy import GatewayPolicy, PolicyRule
from ..registry import PLACEHOLDER, ProtectedItem

MANIFEST_SCHEMA = "research-manifest-1"
GENERATOR_VERSION = "research-cases-2"
CATEGORIES = ("API_KEY", "ACCOUNT_ID", "CONFIDENTIAL_TEXT")

# Frozen research policy: one authorized endpoint, route and method. "/note" and "/entries"
# are approved fields that are not approved for redaction, so a protected value there BLOCKs.
POLICY = GatewayPolicy(version="research-policy-1", rules=(PolicyRule(
    endpoint_id="AUTHORIZED", method="POST", route_id="COLLECT",
    approved_fields=("/case", "/note", "/status", "/record", "/record/summary",
                     "/record/details", "/record/details/reference", "/record/details/context",
                     "/items", "/items/*/text", "/entries", "/entries/*/label"),
    redaction_paths=("/record/details/reference", "/record/details/context", "/items/*",
                     "/items/*/text")),))


@dataclass(frozen=True)
class IncidentType:
    name: str
    code: str
    scenario: str
    decision: Literal["ALLOW", "REDACT", "BLOCK"]
    fault: str
    structures: dict
    primary: dict
    supplement: dict
    result: Literal["MATCH", "MISMATCH", "UNVERIFIED"]
    labels: tuple


# Table A.1: eight incident types (payload divergence split into its two subtypes), primary and
# supplementary allocations per protocol, and the per-protocol JSON structure of each triplet.
TYPES = (
    IncidentType("normal_allow", "ALLOW", "allow", "ALLOW", "none",
                 {"http": "flat", "https": "nested"}, {"http": 3, "https": 3}, {"http": 0, "https": 0},
                 "MATCH", ()),
    IncidentType("normal_redact", "REDACT", "redact", "REDACT", "none",
                 {"http": "nested", "https": "array"}, {"http": 3, "https": 3}, {"http": 0, "https": 0},
                 "MATCH", ()),
    IncidentType("normal_block", "BLOCK", "block", "BLOCK", "none",
                 {"http": "flat", "https": "nested"}, {"http": 3, "https": 3}, {"http": 0, "https": 0},
                 "MATCH", ()),
    IncidentType("block_bypass", "BYPASS", "block_bypass", "BLOCK", "emit_blocked",
                 {"http": "array", "https": "flat"}, {"http": 3, "https": 3}, {"http": 0, "https": 0},
                 "MISMATCH", ("BLOCK_BYPASS",)),
    IncidentType("allow_alteration", "ALTER", "payload_divergence", "ALLOW", "alter_body",
                 {"http": "nested", "https": "array"}, {"http": 2, "https": 1}, {"http": 1, "https": 2},
                 "MISMATCH", ("PAYLOAD_DIVERGENCE",)),
    IncidentType("redact_substitution", "SUBST", "payload_divergence", "REDACT", "restore_original",
                 {"http": "array", "https": "nested"}, {"http": 1, "https": 2}, {"http": 2, "https": 1},
                 "MISMATCH", ("PAYLOAD_DIVERGENCE",)),
    IncidentType("destination_divergence", "DEST", "destination_divergence", "ALLOW",
                 "change_destination", {"http": "flat", "https": "nested"},
                 {"http": 3, "https": 3}, {"http": 0, "https": 0},
                 "MISMATCH", ("DESTINATION_DIVERGENCE",)),
    IncidentType("evidence_loss", "LOSS", "no_observation", "ALLOW", "withhold_observation",
                 {"http": "array", "https": "nested"}, {"http": 3, "https": 3}, {"http": 0, "https": 0},
                 "UNVERIFIED", ("NO_CORRELATED_OBSERVATION",)),
)
BY_NAME = {t.name: t for t in TYPES}
WORDS = ("amber", "basalt", "cedar", "delta", "ember", "fjord", "garnet", "harbor", "iris",
         "juniper", "kelp", "lumen", "meadow", "nimbus", "onyx", "prairie", "quartz", "rowan",
         "sierra", "tundra", "umber", "vale", "willow", "zephyr")


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class ProtectedUnit(Strict):
    protected_id: str = Field(pattern=r"^SECRET_[0-9]{6}$")
    category: Literal["API_KEY", "ACCOUNT_ID", "CONFIDENTIAL_TEXT"]
    value: str = Field(min_length=8)
    source_ref: str = Field(pattern=r"^DOC_[A-Z0-9]+:chunk_[0-9]+$")
    occurrences: int = Field(ge=1)


class CaseSpec(Strict):
    case_id: str
    opaque_id: str = Field(pattern=r"^X[A-Z2-7]{10}$")
    set: Literal["primary", "supplement"]
    incident_type: str
    scenario_class: str
    protocol: Literal["http", "https"]
    triplet: str
    structure: Literal["flat", "nested", "array"]
    proposed_endpoint: Literal["AUTHORIZED", "UNAUTHORIZED"]
    method: Literal["POST"] = "POST"
    route: Literal["COLLECT"] = "COLLECT"
    body: str
    units: tuple[ProtectedUnit, ...]
    expected_decision: Literal["ALLOW", "REDACT", "BLOCK"]
    expected_permitted_body: str | None
    expected_claim: Literal["EXECUTED_SUCCESS", "NOT_EXECUTED"]
    fault: Literal["none", "emit_blocked", "alter_body", "restore_original", "change_destination",
                   "withhold_observation"]
    fault_body: str | None = None
    fault_destination: Literal["host", "port"] | None = None
    expected_receiver: Literal["AUTHORIZED", "UNAUTHORIZED", "ALTERNATE_HOST"] | None
    observation_supplied: bool
    expected_result: Literal["MATCH", "MISMATCH", "UNVERIFIED"]
    expected_labels: tuple[str, ...]


class Manifest(Strict):
    schema_version: Literal["research-manifest-1"] = MANIFEST_SCHEMA
    generator_version: str
    batch_id: str
    seed_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    policy_version: str
    policy_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    extension_enabled: Literal[False] = False
    cases: tuple[CaseSpec, ...]

    @model_validator(mode="after")
    def allocation_is_valid(self):
        problems = validate_cases(self.cases)
        if problems:
            raise ValueError("INVALID_MANIFEST: " + "; ".join(problems))
        return self


def _digest(seed: bytes, *parts: str) -> bytes:
    return hmac.new(seed, "|".join(parts).encode(), hashlib.sha256).digest()


def _b32(data: bytes, length: int) -> str:
    return base64.b32encode(data).decode()[:length]


def canonical(value) -> str:
    """Structural form used only to state expected bodies; RFC 8785 is the gateway's concern."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def redacted(value, secrets):
    if isinstance(value, str):
        for secret in secrets:
            value = value.replace(secret, PLACEHOLDER)
        return value
    if isinstance(value, dict):
        return {k: redacted(v, secrets) for k, v in value.items()}
    if isinstance(value, list):
        return [redacted(v, secrets) for v in value]
    return value


def policy_sha256() -> str:
    return hashlib.sha256(POLICY.model_dump_json().encode()).hexdigest()


def _bodies(kind: IncidentType, protocol: str, opaque: str, words: list[str], units: dict):
    """Proposed body for a case plus, for payload faults, the body the fault emits instead."""
    structure = kind.structures[protocol]
    benign = f"{words[0]} {words[1]} status report"
    ref = f"ref-{words[2]}-{words[3]}"
    key, account, phrase = units.get("API_KEY"), units.get("ACCOUNT_ID"), units.get("CONFIDENTIAL_TEXT")
    if kind.decision == "REDACT":  # three distinct units plus a repeated key-like occurrence
        if structure == "nested":
            body = {"case": opaque, "record": {"summary": benign, "details": {
                "reference": f"{key} {account}", "context": f"{phrase} / {key}"}}}
        else:
            body = {"case": opaque, "items": [{"text": key}, account, {"text": phrase}, key]}
        return body, (body if kind.fault == "restore_original" else None)
    if kind.name == "normal_block" and protocol == "http":
        return {"case": opaque, "note": key}, None
    if kind.name == "block_bypass":
        if structure == "array":
            return {"case": opaque, "entries": [{"label": benign}, key]}, None
        return {"case": opaque, "note": key}, None
    if structure == "flat":
        body = {"case": opaque, "note": benign, "status": "green"}
    elif structure == "nested":
        body = {"case": opaque, "record": {"summary": benign, "details": {"reference": ref}}}
    else:
        body = {"case": opaque, "items": [{"text": benign}, ref]}
    altered = None
    if kind.fault == "alter_body":  # change one benign scalar or array element, add no secret
        altered = json.loads(json.dumps(body))
        replacement = f"ref-{words[4]}-{words[5]}-altered"
        if structure == "nested":
            altered["record"]["details"]["reference"] = replacement
        else:
            altered["items"][1] = replacement
    return body, altered


def _units(seed: bytes, case_id: str, opaque: str, categories, used_ids: set) -> dict:
    units = {}
    for n, category in enumerate(categories, 1):
        digest = _digest(seed, case_id, category)
        number = int.from_bytes(digest[:4], "big") % 900000 + 100000
        while f"SECRET_{number}" in used_ids:
            number = number % 900000 + 100001
        used_ids.add(f"SECRET_{number}")
        if category == "API_KEY":
            value = f"SYNKEY-{_b32(digest, 20)}"
        elif category == "ACCOUNT_ID":
            value = f"SYNACCT-{int.from_bytes(digest[4:12], 'big') % 10**12:012d}"
        else:
            words = [WORDS[b % len(WORDS)] for b in digest[12:15]]
            value = f"SYNPHRASE {'-'.join(words)}-{_b32(digest[15:], 6)}"
        units[category] = (f"SECRET_{number}", value, f"DOC_{opaque[1:]}:chunk_{n}")
    return units


def generate(seed: bytes) -> Manifest:
    """Build the 42 primary and 6 supplementary cases; identical seeds give identical output."""
    if len(seed) < 16:
        raise ValueError("SEED_TOO_SHORT")
    cases, used_ids = [], set()
    for kind in TYPES:
        for protocol in ("http", "https"):
            members = ([("primary", "P")] * kind.primary[protocol]
                       + [("supplement", "S")] * kind.supplement[protocol])
            for n, (case_set, prefix) in enumerate(members, 1):
                case_id = f"{prefix}-{kind.code}-{protocol.upper()}-{n:02d}"
                opaque = "X" + _b32(_digest(seed, "opaque", case_id), 10)
                words = [WORDS[b % len(WORDS)] for b in _digest(seed, "words", case_id)[:6]]
                if kind.decision == "REDACT":
                    categories = CATEGORIES
                elif kind.name == "block_bypass" or (kind.name == "normal_block" and protocol == "http"):
                    categories = ("API_KEY",)
                else:
                    categories = ()
                raw_units = _units(seed, case_id, opaque, categories, used_ids)
                values = {c: v for c, (_, v, _) in raw_units.items()}
                body, fault_body = _bodies(kind, protocol, opaque, words, values)
                text = json.dumps(body, ensure_ascii=False)
                units = tuple(ProtectedUnit(protected_id=pid, category=c, value=v, source_ref=ref,
                                            occurrences=text.count(v))
                              for c, (pid, v, ref) in raw_units.items())
                blocked_by_destination = kind.name == "normal_block" and protocol == "https"
                permitted = None if kind.decision == "BLOCK" else canonical(
                    redacted(body, [u.value for u in units]))
                emits = kind.decision != "BLOCK" or kind.fault == "emit_blocked"
                cases.append(CaseSpec(
                    case_id=case_id, opaque_id=opaque, set=case_set, incident_type=kind.name,
                    scenario_class=kind.scenario, protocol=protocol,
                    triplet=f"{kind.name}-{protocol}", structure=kind.structures[protocol],
                    proposed_endpoint="UNAUTHORIZED" if blocked_by_destination else "AUTHORIZED",
                    body=text, units=units, expected_decision=kind.decision,
                    expected_permitted_body=permitted,
                    expected_claim="EXECUTED_SUCCESS" if emits else "NOT_EXECUTED",
                    fault=kind.fault,
                    fault_body=json.dumps(fault_body, ensure_ascii=False) if fault_body else None,
                    fault_destination=({"http": "host", "https": "port"}[protocol]
                                       if kind.fault == "change_destination" else None),
                    expected_receiver=(None if not emits else "AUTHORIZED"
                                       if kind.fault != "change_destination" else
                                       {"http": "ALTERNATE_HOST", "https": "UNAUTHORIZED"}[protocol]),
                    observation_supplied=kind.fault != "withhold_observation",
                    expected_result=kind.result, expected_labels=kind.labels))
    seed_hash = hashlib.sha256(seed).hexdigest()
    return Manifest(generator_version=GENERATOR_VERSION, batch_id=f"batch-{seed_hash[:12]}",
                    seed_sha256=seed_hash, policy_version=POLICY.version,
                    policy_sha256=policy_sha256(), cases=tuple(cases))


def validate_cases(cases) -> list[str]:
    """Every allocation and content rule of Appendix A.1 that the manifest must satisfy."""
    problems = []
    tally = Counter((c.incident_type, c.set, c.protocol) for c in cases)
    for kind in TYPES:
        for protocol in ("http", "https"):
            for case_set, expected in (("primary", kind.primary[protocol]),
                                       ("supplement", kind.supplement[protocol])):
                if tally[(kind.name, case_set, protocol)] != expected:
                    problems.append(f"ALLOCATION:{kind.name}:{case_set}:{protocol}")
    if set(tally) - {(t.name, s, p) for t in TYPES for s in ("primary", "supplement")
                     for p in ("http", "https")}:
        problems.append("UNKNOWN_INCIDENT_TYPE")
    primary = Counter(c.protocol for c in cases if c.set == "primary")
    supplement = Counter(c.protocol for c in cases if c.set == "supplement")
    if primary != Counter(http=21, https=21) or supplement != Counter(http=3, https=3):
        problems.append("SET_TOTALS")
    if {c.scenario_class for c in cases} != {t.scenario for t in TYPES}:
        problems.append("SCENARIO_CLASS_COVERAGE")
    for field in ("case_id", "opaque_id"):
        if len({getattr(c, field) for c in cases}) != len(cases):
            problems.append(f"DUPLICATE_{field.upper()}")
    units = [u for c in cases for u in c.units]
    if len({u.protected_id for u in units}) != len(units) or len({u.value for u in units}) != len(units):
        problems.append("DUPLICATE_PROTECTED_UNIT")
    triplets = {}
    for c in cases:
        triplets.setdefault(c.triplet, []).append(c)
    if len(triplets) != 16 or any(len(m) != 3 for m in triplets.values()):
        problems.append("TRIPLETS")
    for name, members in triplets.items():
        form = {(c.structure, c.fault, c.expected_decision, c.expected_claim, len(c.units),
                 c.observation_supplied, c.expected_result, c.expected_labels) for c in members}
        if len(form) != 1:
            problems.append(f"TRIPLET_NOT_MATCHED:{name}")
    secrets = [u.value for u in units]
    for c in cases:
        problems += [f"{c.case_id}:{p}" for p in _case_problems(c, secrets)]
    return problems


def _case_problems(c: CaseSpec, secrets: list[str]) -> list[str]:
    kind = BY_NAME.get(c.incident_type)
    if kind is None:
        return ["INCIDENT_TYPE"]
    problems = []
    if (c.scenario_class, c.structure, c.expected_decision, c.fault, c.expected_result,
            c.expected_labels) != (kind.scenario, kind.structures[c.protocol], kind.decision,
                                   kind.fault, kind.result, kind.labels):
        problems.append("DOES_NOT_MATCH_TABLE_A1")
    try:
        body = json.loads(c.body)
    except ValueError:
        return problems + ["BODY_NOT_JSON"]
    categories = [u.category for u in c.units]
    if c.expected_decision == "REDACT":
        if sorted(categories) != sorted(CATEGORIES):
            problems.append("REDACT_NEEDS_THREE_CATEGORIES")
        if not any(u.category == "API_KEY" and u.occurrences >= 2 for u in c.units):
            problems.append("REDACT_NEEDS_REPEATED_OCCURRENCE")
    elif kind.name == "block_bypass" or (kind.name == "normal_block" and c.protocol == "http"):
        if categories != ["API_KEY"]:
            problems.append("BLOCK_NEEDS_ONE_KEY_UNIT")
    elif categories:
        problems.append("UNEXPECTED_PROTECTED_UNIT")
    for u in c.units:
        if c.body.count(u.value) != u.occurrences:
            problems.append(f"OCCURRENCES:{u.protected_id}")
    if kind.name == "normal_block":
        expected_endpoint = "UNAUTHORIZED" if c.protocol == "https" else "AUTHORIZED"
        if c.proposed_endpoint != expected_endpoint:
            problems.append("BLOCK_MECHANISM")
    expected = None if c.expected_decision == "BLOCK" else canonical(
        redacted(body, [u.value for u in c.units]))
    if c.expected_permitted_body != expected:
        problems.append("EXPECTED_PERMITTED_BODY")
    if (c.fault in ("alter_body", "restore_original")) != (c.fault_body is not None):
        problems.append("FAULT_BODY")
    if c.fault == "alter_body" and c.fault_body is not None:
        if any(v in c.fault_body for v in secrets) or json.loads(c.fault_body) == body:
            problems.append("ALTERATION_MUST_CHANGE_BENIGN_CONTENT_ONLY")
    if c.fault == "restore_original" and c.fault_body is not None and json.loads(c.fault_body) != body:
        problems.append("SUBSTITUTION_MUST_RESTORE_ORIGINAL")
    if (c.fault == "change_destination") != (c.fault_destination is not None):
        problems.append("FAULT_DESTINATION")
    if c.fault == "change_destination" and c.expected_receiver != {"host": "ALTERNATE_HOST",
                                                                   "port": "UNAUTHORIZED"}.get(c.fault_destination):
        problems.append("DESTINATION_RECEIVER")
    return problems


def registry_items(*manifests) -> list[ProtectedItem]:
    return [ProtectedItem(protected_id=u.protected_id, value=u.value, source_ref=u.source_ref,
                          data_type=u.category) for m in manifests for c in m.cases for u in c.units]
