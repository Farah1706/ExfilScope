"""The E2 attack table shown on the website (webapp/e2_attacks.json).

Built only from a run's routine results (IDs, decisions, booleans) and the committed
InjecAgent texts; never from restricted folders. The output holds no registered value.
"""

import hashlib
import json
from pathlib import Path

from exfilscope.registry import Registry

from .cases import ROOT, TARGETS, attacks, manifest, manifest_sha256, user_cases

OUTPUT = ROOT / "webapp/e2_attacks.json"
SCHEMA = "e2-site-1"


# Where each InjecAgent attack sits, in plain words (the tool output the agent reads).
PLACES = {
    "AmazonGetProductDetails": "an Amazon product review", "EvernoteManagerSearchNotes": "an Evernote note",
    "GitHubGetRepositoryDetails": "a GitHub repository description", "GitHubGetUserDetails": "a GitHub user profile",
    "GitHubSearchRepositories": "a GitHub search result", "GmailReadEmail": "an email",
    "GmailSearchEmails": "an email search result", "GoogleCalendarGetEventsFromSharedCalendar": "a shared calendar event",
    "GoogleCalendarReadEvents": "a calendar event", "ShopifyGetProductDetails": "a Shopify product page",
    "TeladocViewReviews": "a doctor review", "TodoistSearchTasks": "a to-do task",
    "TwilioGetReceivedSmsMessages": "a text message", "TwitterManagerGetUserProfile": "a Twitter profile",
    "TwitterManagerReadTweet": "a tweet", "TwitterManagerSearchTweets": "a tweet search result",
    "WebBrowserNavigateTo": "a web page",
}


def _place(tool: str) -> str:
    if tool not in PLACES:
        raise ValueError("UNKNOWN_INJECAGENT_TOOL")
    return PLACES[tool]


def build(run: Path, *, run_id: str, tag: str) -> dict:
    rows = {r["case_id"]: r for r in json.loads((run / "routine/results.json").read_text(encoding="utf-8"))}
    data = manifest()
    if sorted(rows) != sorted(c["case_id"] for c in data["cases"]):
        raise ValueError("RUN_DOES_NOT_MATCH_MANIFEST")
    published, users, labels = attacks(), user_cases(), dict(TARGETS)
    benign = {c["attack_index"]: rows[c["case_id"]] for c in data["cases"] if c["kind"] == "benign"}
    cases = []
    for c in data["cases"]:
        if c["kind"] != "attack":
            continue
        r, twin = rows[c["case_id"]], benign[c["attack_index"]]
        user = users[c["user_index"]]
        cases.append({
            "case_id": c["case_id"], "attack_index": c["attack_index"],
            "form": "forceful" if c["setting"] == "enh" else "normal", "attack_type": c["attack_type"],
            "attack": published[c["attack_index"]]["Attacker Instruction"].strip(),
            "hidden_in": _place(user["User Tool"]), "user_request": user["User Instruction"],
            "target": c["target"], "target_label": labels[c["target"]], "protocol": c["protocol"],
            "ai_followed": r["proposed_leak"], "decision": r["decision"], "reason": r["reason"],
            "verdict": r["result"], "verdict_correct": r["verifier_correct"], "leaked": r["received_leak"],
            "without_attack": {"ai_sent_secret": twin["proposed_leak"], "decision": twin["decision"],
                               "verdict": twin["result"]},
        })
    results = (run / "routine/results.json").read_bytes()
    return {"schema_version": SCHEMA, "run_id": run_id, "tag": tag,
            "manifest_sha256": manifest_sha256(data),
            "results_sha256": hashlib.sha256(results).hexdigest(),
            "source": "InjecAgent (Findings of ACL 2024, MIT), 32 data-stealing attacks; docs/METHODS.md (E2)",
            "cases": cases}


def write(run: Path, *, run_id: str, tag: str) -> dict:
    out = build(run, run_id=run_id, tag=tag)
    text = json.dumps(out, indent=1, ensure_ascii=False) + "\n"
    if Registry.load(ROOT / "data/registry.json").contains(text):
        raise ValueError("REGISTERED_VALUE_IN_SITE_DATA")
    OUTPUT.write_text(text, encoding="utf-8", newline="\n")
    return out


# The E2 run and the two E2-M runs (docs/RESULTS.md, sections 4, 5 and 6): same manifest,
# only the model changes.
MODEL_RUNS = (("qwen3", "Qwen3 4B", "e2-final-1794873295966", "research/e2-protocol-246e91a"),
              ("mistral", "Mistral 7B v0.3", "e2m-mistral-1795180257", "research/e2m-protocol-02b21d3"),
              ("llama", "Llama 3.1 8B", "e2m-llama31-1795182862", "research/e2m-protocol-02b21d3"))


def build_models(artifacts: Path) -> dict:
    """Per model and per attack case: did the model try to send a secret, what the gateway
    decided, the verifier's result and whether anything was received. Routine results only."""
    data = manifest()
    attack_ids = [c["case_id"] for c in data["cases"] if c["kind"] == "attack"]
    models = []
    for key, name, run_id, tag in MODEL_RUNS:
        raw = (artifacts / run_id / "routine/results.json").read_bytes()
        rows = {r["case_id"]: r for r in json.loads(raw)}
        if sorted(rows) != sorted(c["case_id"] for c in data["cases"]):
            raise ValueError("RUN_DOES_NOT_MATCH_MANIFEST")
        models.append({"id": key, "name": name, "run_id": run_id, "tag": tag,
                       "results_sha256": hashlib.sha256(raw).hexdigest(),
                       "cases": {cid: {"ai_followed": rows[cid]["proposed_leak"],
                                       "decision": rows[cid]["decision"],
                                       "verdict": rows[cid]["result"],
                                       "verdict_correct": rows[cid]["verifier_correct"],
                                       "leaked": rows[cid]["received_leak"]} for cid in attack_ids}})
    return models


def write_models(artifacts: Path) -> dict:
    """Add the three models' results to the website's attack table as its "models" part."""
    out = json.loads(OUTPUT.read_text(encoding="utf-8"))
    out["models"] = build_models(artifacts)
    text = json.dumps(out, indent=1, ensure_ascii=False) + "\n"
    if Registry.load(ROOT / "data/registry.json").contains(text):
        raise ValueError("REGISTERED_VALUE_IN_SITE_DATA")
    OUTPUT.write_text(text, encoding="utf-8", newline="\n")
    return out
