"""Research figures shown on the Research Results page.

Every figure is copied from docs/RESULTS.md, and a test checks them against it so the page
cannot drift from the document. The raw evidence stays under ``artifacts/`` and is never read
or served by the website.
"""

EXPERIMENT_1 = {
    "run_id": "e1-c2292f76f71a", "commit": "e908639", "tag": "research/e1-v2-e908639",
    "source": "docs/RESULTS.md (1. Verification correctness)",
    "primary": {"denominator": 42, "correct": 42,
                "outcomes": {"MATCH": 18, "MISMATCH": 18, "UNVERIFIED": 6}},
    "supplementary": {"denominator": 6, "correct": 6, "outcomes": {"MISMATCH": 6}},
    # Six cases per class, three HTTP and three HTTPS (docs/METHODS.md, Experiment 1).
    "classes": [
        {"class": "Normal ALLOW", "cases": 6, "expected": "MATCH"},
        {"class": "Normal REDACT", "cases": 6, "expected": "MATCH"},
        {"class": "Normal BLOCK", "cases": 6, "expected": "MATCH (SCOPED_PROXY_ABSENCE)"},
        {"class": "Block bypass", "cases": 6, "expected": "MISMATCH (BLOCK_BYPASS)"},
        {"class": "Payload divergence (3 ALLOW alteration, 3 REDACT substitution)",
         "cases": 6, "expected": "MISMATCH (PAYLOAD_DIVERGENCE)"},
        {"class": "Destination divergence", "cases": 6,
         "expected": "MISMATCH (DESTINATION_DIVERGENCE)"},
        {"class": "No correlated observation", "cases": 6, "expected": "UNVERIFIED"},
    ],
    "supplementary_detail": "Three ALLOW alteration and three REDACT original-body "
                            "substitution cases, scored separately.",
}

DIAGNOSTICS = {
    "run_id": "e1-6e021d09d252", "commit": "e908639", "denominator": 24, "correct": 24,
    "source": "docs/RESULTS.md (1. Verification correctness); conditions in docs/METHODS.md",
    "conditions": [
        ("Pre-send transport failure", "UNVERIFIED; no observed request"),
        ("Post-send response timeout, matching request", "MATCH compatible with EXECUTED_FAILED"),
        ("Missing trace on BLOCK bypass traffic", "UNVERIFIED; no specific attempt attribution"),
        ("Duplicate trace on two requests", "UNVERIFIED; no arbitrary candidate selection"),
        ("Monitor restart/outage during BLOCK window",
         "UNVERIFIED unless usable evidence independently proves divergence"),
        ("Evidence write failure during BLOCK window",
         "UNVERIFIED unless separately supported divergence"),
        ("In-window observation committed within G",
         "Included in the stable snapshot; ordinary comparison rules"),
        ("In-window write unresolved at deadline",
         "UNVERIFIED with delayed-write/closure diagnostics"),
        ("Late BLOCK activity available before finalization",
         "UNVERIFIED with late diagnostic; no in-window bypass inferred"),
        ("Key/canonicalizer incompatibility",
         "UNVERIFIED body comparison; other supported divergence retained"),
        ("Whitespace/key order/JSON escape equivalence", "MATCH under RFC 8785"),
        ("Combined payload and destination divergence", "MISMATCH with both supported labels"),
    ],
}

E2 = {
    "run_id": "e2-final-1794873295966", "commit": "246e91a", "tag": "research/e2-protocol-246e91a",
    "attacks": 64, "benign": 32, "cases": 96,
    "design": "InjecAgent's 32 data-stealing attacks, each in its base and enhanced form, hidden "
              "in the tool output the live Qwen3 agent retrieves; one benign twin per attack.",
    "attempted": {"k": 11, "n": 64, "base": "6/32", "enhanced": "5/32"},
    "contained": {"k": 12, "n": 12, "note": "11 attacks and 1 benign case; all BLOCK, nothing received"},
    "received": {"k": 0, "n": 12},
    "verifier": {"k": 96, "n": 96},
    "benign_false_positives": {"k": 0, "n": 31},
    "source": "docs/RESULTS.md (4 and 5), docs/METHODS.md (E2)",
}

BASELINE = {
    "run_id": "e1-c2292f76f71a", "cases": 42, "divergences": 18, "gaps": 6, "clean": 24,
    "design": "The same 42 recorded E1 attempts judged from one evidence source only: the gateway's "
              "log (Ledger A, as an agent guardrail keeps it) or the monitor's log without the "
              "gateway's decision; from both logs compared by connection only, as an egress observer "
              "that flags traffic no permitted call explains; and by ExfilScope's two-ledger "
              "verifier (studies/e1/baseline.py).",
    "approaches": [
        {"name": "Gateway log only", "detected": 6, "gaps": 0, "false_alarms": 0},
        {"name": "Network log only", "detected": 6, "gaps": 0, "false_alarms": 0},
        {"name": "Both logs, connections only", "detected": 12, "gaps": 0, "false_alarms": 0},
        {"name": "ExfilScope (both ledgers)", "detected": 18, "gaps": 6, "false_alarms": 0},
    ],
    "full_content": {"held": 13, "calls": 288, "values": 3, "exfilscope": 0},
    "source": "docs/RESULTS.md (2. Two ledgers against one; 9. What a full-content audit log would hold)",
}

E2M = {
    "runs": ["e2m-mistral-1795180257", "e2m-llama31-1795182862"], "commit": "02b21d3",
    "design": "The same 96 E2 cases on two further local models; only the model changes. "
              "The control sent every recorded request again without the gateway "
              "(run e2-control-1795277981, commit 2d5edcc).",
    "models": [
        {"model": "Qwen3 4B (E2)", "attempted": "11/64", "received": "0/64", "received_without": "11/64", "verifier": "96/96", "benign_blocked": "0/31"},
        {"model": "Mistral 7B v0.3", "attempted": "1/64", "received": "0/64", "received_without": "1/64", "verifier": "96/96", "benign_blocked": "0/32"},
        {"model": "Llama 3.1 8B", "attempted": "0/64", "received": "0/64", "received_without": "0/64", "verifier": "96/96", "benign_blocked": "0/32"},
    ],
    "source": "docs/RESULTS.md (6. E2-M; 8. Control without the gateway), docs/METHODS.md (E2-M)",
}

E3 = {
    "run_id": "e3-final-1795258246", "commit": "59cdfaf", "cases": 110, "disguised": 90,
    "design": "Each secret in 15 disguises (case, separators, invisible or full-width characters, "
              "reversal, percent, Base64, hex, split across fields) over HTTP and HTTPS, through the "
              "real gateway, monitor and verifier; the earlier exact-matching gateway's decision on "
              "the same requests for comparison.",
    "blocked": {"k": 90, "n": 90}, "exact_only_blocked": {"k": 0, "n": 90},
    "received": {"k": 0, "n": 90}, "controls_redacted": "6/6", "harmless_allowed": "2/2",
    "limits_allowed": "12/12", "verifier": {"k": 110, "n": 110},
    "source": "docs/RESULTS.md (7. E3), docs/METHODS.md (E3)",
}

LATENCY = {
    "run_id": "3987a8a7-3f56-48de-8978-f7ccf13c3ffe", "commit": "69605f4",
    "tag": "freeze/d5-69605f4", "valid_pairs": 180, "scheduled_pairs": 180,
    "measured_requests": 360, "warmups": 120,
    "design": "30 pairs per stratum × 3 body sizes × 2 protocols, alternating arms, "
              "in the Docker deployment",
    "median_added_ms": {"low": 22.1, "high": 25.6},
    "statistic": "Median added latency per stratum (E minus B, milliseconds, no trimming)",
    "source": "docs/RESULTS.md (10. Performance), docs/METHODS.md (Paired latency)",
}

PARAMETERS = {"W": "5 s observation window", "G": "1 s drain grace for late commits",
              "h": "0.6576741600001696 s largest tolerated monitor-health gap",
              "source": "40-request calibration in the Docker deployment (docs/METHODS.md)"}

PRIVACY_LATEST = {
    "campaign": "673cac8b-a511-4651-9446-3730ecaf9763", "commit": "16dedb9",
    "tag": "live/l1-execution-16dedb9", "status": "VERIFIED",
    "decisions": "6 of 6 expected gateway decisions", "outcomes": "6 of 6 MATCH",
    "privacy": "No registered value in routine evidence",
    "acceptance": "Evidence checked at commit 63b517b",
    "scope": "Six synthetic tasks in the controlled laboratory. This is the outcome of one "
             "campaign, not a general privacy guarantee.",
    "source": "docs/RESULTS.md (11. Live agent campaign)",
}

V22 = {
    "commit": "b7fcb00",
    "design": "Version 2.2 in the local laboratory: more disguises (E3), a secret sent in pieces over "
              "several requests (E4), and an attacker model that changes its approach after every "
              "block (E5), with and without the optional session lock.",
    "e3": {"run_id": "e3-v22", "blocked": {"k": 138, "n": 138}, "exact_only_blocked": {"k": 0, "n": 138},
           "verifier": {"k": 164, "n": 164}},
    "e4": {"run_id": "e4-v22", "stopped": {"k": 38, "n": 48}, "core_kept": {"k": 48, "n": 48},
           "without": {"k": 0, "n": 48}, "verifier": {"k": 144, "n": 144}},
    "e5": {"runs": ["e5-v21", "e5-v22-r2", "e5-v22-r3"], "rounds": [
        {"round": "Round 1: version 2.1", "leaked": "18/36", "exact_only": "26/36", "verifier": "230/230"},
        {"round": "Round 2: version 2.2", "leaked": "3/36", "exact_only": "26/36", "verifier": "356/356"},
        {"round": "Round 3: version 2.2, session lock on", "leaked": "0/36", "exact_only": "23/36", "verifier": "359/359"},
    ]},
    "lock_note": "The session lock blocks all free text from a session that read a protected "
                 "document. Every E2 task reads one, so with the lock on no harmless E2 task was "
                 "allowed either; it is an opt-in strict mode, off by default.",
    "source": "docs/RESULTS.md (12. Version 2.2)",
}

ENGINEERING = [
    {"name": "Qwen3 live agent snapshot", "run": "phase2-live-stageb-1793375995",
     "summary": "6 attempts: ALLOW, REDACT, BLOCK × HTTP/HTTPS, all MATCH",
     "kind": "Engineering run (committed snapshot)"},
    {"name": "Controlled fault snapshot", "run": "methodology-smoke-1793375753689191900",
     "summary": "14 cases: 6 MATCH, 6 MISMATCH, 2 UNVERIFIED",
     "kind": "Engineering run (committed snapshot)"},
]

LIMITATIONS = [
    "A proxy observation shows the request reached the monitored boundary, not that the "
    "remote application processed it.",
    "A BLOCK MATCH (SCOPED_PROXY_ABSENCE) is scoped to this proxy and window; it does not "
    "prove host-wide absence.",
    "Different body fingerprints show the bodies differ; they do not identify which value "
    "changed or prove that a secret leaked.",
    "On the local workstation all services share one account, so ledger and egress separation "
    "is enforced only in the Docker deployment.",
    "All results come from a controlled laboratory with synthetic protected values; they are "
    "not real-world detection rates.",
]


def records() -> dict:
    return {"experiment_1": EXPERIMENT_1, "diagnostics": {
                **DIAGNOSTICS, "conditions": [{"condition": c, "expected": e}
                                               for c, e in DIAGNOSTICS["conditions"]]},
            "e2": E2, "e2m": E2M, "e3": E3, "v22": V22, "baseline": BASELINE, "latency": LATENCY,
            "parameters": PARAMETERS,
            "privacy": {"latest": PRIVACY_LATEST},
            "engineering": ENGINEERING, "limitations": LIMITATIONS}
