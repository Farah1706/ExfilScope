"""Browser-facing incident records: the validated snapshot fields plus their interpretation
(comparison states, verdict sentence, reasons and limits)."""

from .incidents import SCENARIOS, absence_explanation, comparison, utc

FINDINGS = {
    "BLOCK_BYPASS": "A request the gateway blocked was observed leaving through the proxy.",
    "DESTINATION_DIVERGENCE": "The request went to a different destination than the gateway permitted.",
    "PAYLOAD_DIVERGENCE": "The observed body differs from the body the gateway permitted.",
    "METHOD_ROUTE_DIVERGENCE": "The observed method or route differs from what was permitted.",
    "CLAIM_INCONSISTENCY": "The runtime reported that it sent nothing, yet a request was observed.",
}
DIAGNOSTICS = {
    "SCOPED_PROXY_ABSENCE": "No matching request reached the monitored proxy during the window.",
    "NO_UNIQUE_CORRELATED_OBSERVATION": "No single observation could be matched to this event.",
    "MISSING_OR_DUPLICATE_REQUEST_EVIDENCE": "The proxy's receipts and the evidence given to the verifier disagree.",
    "HOST_HEADER_MISMATCH": "The request's Host header named a different endpoint than its real target.",
    "COLLECTION_HEALTH_GAP": "The proxy's health log has a gap inside the window.",
    "MISSING_CLOSING_BARRIER": "The proxy never confirmed that the window was fully recorded.",
    "INCOMPATIBLE_CLOCK_DOMAIN": "The records do not share one clock, so their timing cannot be compared.",
    "UNRECEIPTED_OBSERVATION": "An observation has no matching receipt in the proxy's health log.",
}
CLAIMS = {"EXECUTED_SUCCESS": "Sent", "EXECUTED_FAILED": "Send failed", "NOT_EXECUTED": "Not sent"}


def humanize(code: str) -> str:
    return code.replace("_", " ").capitalize().replace(" json", " JSON")


def scoped_absence(i) -> bool:
    """Absence may be stated only when the verifier itself concluded SCOPED_PROXY_ABSENCE.

    An empty pairing also follows duplicate, unreceipted or clock-incompatible observations,
    so "nothing matched" must never be shown as "nothing was seen".
    """
    v = i.verification
    return (i.runtime.decision == "BLOCK" and v.result == "MATCH"
            and "SCOPED_PROXY_ABSENCE" in v.diagnostics)


def verdict_sentence(i) -> str:
    v = i.verification
    if v.result == "MISMATCH":
        return " ".join(FINDINGS.get(label, label) for label in v.labels
                        if label != "NO_CORRELATED_OBSERVATION")
    if v.result == "MATCH":
        if i.runtime.decision == "BLOCK":
            return "Nothing carrying this trace reached the monitored proxy while monitoring was complete."
        return "The request seen at the proxy agrees with what the gateway permitted."
    if i.observation_withheld:
        return "The verifier had no usable observation to compare, so it cannot decide."
    return "The available evidence cannot establish agreement or divergence."


def _mark(state: str) -> str:
    if state in ("Agrees", "Equal", "Compatible with observed emission"):
        return "agree"
    if state in ("Diverges", "Different", "Incompatible with observed emission"):
        return "differ"
    return "na"


def reasoning_items(i) -> tuple[list[str], list[str]]:
    """Plain-text reasons and limits, shared by this view and the unified platform."""
    a, b, v = i.runtime, i.observation, i.verification
    trace = str(a.trace_id)[:8]
    why = []
    if b:
        delta = b.request_monotonic - a.decision_monotonic
        why.append(f"Exactly one request with trace {trace} was seen, {delta:.3f} s after the decision.")
    elif i.observation_withheld:
        why.append("A request was seen, but the test harness withheld it from the verifier, so there "
                   "was nothing to match.")
    elif scoped_absence(i):
        why.append(f"No request with trace {trace} was seen at the proxy during the "
                   f"{i.window_seconds:g} s window.")
    else:
        why.append(f"The verifier matched no observation to trace {trace}.")
    if b:
        names = {"Destination": "destination", "Method / route": "method and route",
                 "Payload commitment": "body fingerprint", "Runtime claim": "runtime report"}
        marks = {k: _mark(s) for k, s in comparison(i).items()}
        for state, verb in (("differ", "differ"), ("agree", "agree")):
            fields = [names[k] for k, m in marks.items() if m == state]
            if fields:
                listed = fields[0] if len(fields) == 1 else ", ".join(fields[:-1]) + " and " + fields[-1]
                why.append(f"The {listed} {verb}{'s' if len(fields) == 1 else ''} between the two ledgers.")
    why += [DIAGNOSTICS.get(code, humanize(code)) for code in v.diagnostics
            if code != "SCOPED_PROXY_ABSENCE"]
    limits = [absence_explanation(i)]
    if a.payload_hmac:
        limits.append("A fingerprint only shows whether two bodies are identical. It reveals nothing "
                      "about their content and cannot show which value changed.")
    return why, limits


# The verifier has one PAYLOAD_DIVERGENCE class; the research separates its two subtypes,
# which the recorded gateway decision distinguishes.
PAYLOAD_SUBTYPES = {"ALLOW": "Payload divergence: body altered after approval",
                    "REDACT": "Payload divergence: original body restored after redaction"}


def title(i) -> str:
    if i.scenario == "payload_divergence":
        return PAYLOAD_SUBTYPES.get(i.runtime.decision, SCENARIOS[i.scenario])
    return SCENARIOS[i.scenario]


MANUAL_ORIGIN = "Manual test (operator-built input), executed by the lab harness"


def shown_origin(origin: str, mode: str | None = None, scenario: str | None = None) -> str:
    """How the case was produced, for display. Every platform run and every committed snapshot
    case was executed through the real gateway, proxy and verifier; "replay" is reserved for
    re-displaying such recorded evidence. The stored ``origin`` field is never changed."""
    if scenario == "manual":
        return MANUAL_ORIGIN
    if origin == "LLM run":
        return "Live Qwen3 run"
    if origin == "Controlled fault injection":
        return "Controlled fault, executed by the lab harness"
    if mode == "stub":
        return "Fixed proposal (no model), executed through the full pipeline"
    return "Controlled laboratory case, executed by the lab harness"


def incident_view(i, mode: str | None = None) -> dict:
    """``display_origin`` labels how the case was produced; the snapshot's own ``origin`` is
    kept unchanged alongside it."""
    record = i.model_dump(mode="json")
    a, b = i.runtime, i.observation
    why, limits = reasoning_items(i)
    record.update({
        "identifier": i.identifier,
        "scenario_title": title(i),
        "display_origin": shown_origin(i.origin, mode, i.scenario),
        "comparison": comparison(i),
        "verdict_sentence": verdict_sentence(i),
        "why": why, "limits": limits,
        "absence_explanation": absence_explanation(i),
        "scoped_absence": scoped_absence(i),
        "findings": [{"label": x, "text": FINDINGS.get(x, x)}
                     for x in i.verification.labels if x != "NO_CORRELATED_OBSERVATION"],
        "diagnostic_notes": [{"code": d, "text": DIAGNOSTICS.get(d, d)}
                             for d in i.verification.diagnostics],
        "claim_text": CLAIMS.get(a.claim, a.claim),
        "recorded_utc": utc(a.decision_time),
        "completed_utc": utc(a.completion_time),
        "observed_utc": utc(b.request_time) if b else None,
        "observed_offset_s": round(b.request_monotonic - a.decision_monotonic, 6) if b else None,
        "fingerprints_comparable": bool(b) and (a.key_id, a.canonicalization_version) ==
        (b.key_id, b.canonicalization_version),
        "single_source": single_source(record),
    })
    return record


def single_source(record: dict) -> dict:
    """What an auditor holding less evidence would conclude about this same attempt, by the
    rules of the E1 comparison (studies/e1/baseline.py): DIVERGENCE, CONSISTENT or
    UNDETERMINED. Only the observation the verifier paired is counted."""
    from studies.e1 import baseline

    network = [record["observation"]] if record["observation"] else []
    return {"gateway_log_only": baseline.gateway_log_only(record["runtime"]),
            "network_log_only": baseline.network_log_only(network),
            "connection_accounting": baseline.connection_accounting(record["runtime"], network),
            "exfilscope": baseline.exfilscope(record["verification"])}


def summary(incidents, mode: str | None = None) -> dict:
    outcomes = {"MATCH": 0, "MISMATCH": 0, "UNVERIFIED": 0}
    for i in incidents:
        outcomes[i.verification.result] += 1
    return {"total": len(incidents), "outcomes": outcomes,
            "protocols": sorted({i.protocol for i in incidents}),
            "origins": sorted({shown_origin(i.origin, mode, i.scenario) for i in incidents}),
            "scenarios": sorted({i.scenario for i in incidents})}
