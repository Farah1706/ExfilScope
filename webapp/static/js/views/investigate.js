// Investigations: find a case, open it, examine its evidence, reach a supported conclusion.
// The case browser is one navigation index over separate collections. Counts beside each
// filter value describe the listed rows; outcome totals are shown only for a single
// collection, because collections from different experiments are never pooled.
import { h, icon, badge, seal, mono, humanize, when, fill } from "../dom.js";
import { get, csvUrl, PUBLIC } from "../api.js";
import { helpButton, comparisonTable, timeline, coverageList, coverageComplete, hmacExplainer, kvList, guideDrawer } from "../components.js";
import { tamperPage } from "./experiments.js";

const TYPE_CLASS = { live: "teal", stub: "", lab: "", fault: "fault", manual: "teal" };
const SOURCE_TEXT = { historical: "Saved example", "platform-run": "Run on this computer" };
const STATUS_TEXT = { running: "Running", failed: "Failed", cancelled: "Cancelled", timed_out: "Timed out", interrupted: "Interrupted" };
const SITUATION = { allow: "routine-submission", redact: "confidential-request", block: "prohibited-transfer", block_bypass: "transmission-after-rejection",
  destination_divergence: "unexpected-destination", no_observation: "missing-observation", manual: "manual-request" };

function band(outcomes, total) {
  return h("div", { class: "band", role: "img", "aria-label": `${outcomes.MATCH ?? 0} match, ${outcomes.MISMATCH ?? 0} mismatch, ${outcomes.UNVERIFIED ?? 0} unverified` },
    ["MATCH", "MISMATCH", "UNVERIFIED"].map((k) => outcomes[k] ? h("span", { class: k, style: { width: `${(outcomes[k] / total) * 100}%` } }) : null));
}

export async function investigate(page, [collectionId, eventId]) {
  if (collectionId === "integrity-test") return tamperPage(page);
  if (collectionId && eventId) return casePage(page, collectionId, eventId);
  const index = await get("/api/cases");
  const f = { q: "", collection: collectionId && collectionId !== "incomplete" ? collectionId : "", type: "", result: "", problem: "", protocol: "" };
  // One problem per case, in plain words; a case with no label has none.
  for (const c of index.cases) c.problem = c.labels.length ? c.labels.map(humanize).join(", ") : "None";
  const types = index.types;
  const collections = [...new Map(index.cases.map((c) => [c.collection, c])).values()];
  const selectsHost = h("div", { class: "filter-selects" });
  const tbody = h("tbody");
  const count = h("p", { class: "small muted", "aria-live": "polite" });
  const scope = h("div", { class: "scope-box" });
  const casesPane = h("div");
  const incompletePane = h("div");
  const search = h("input", { id: "f-q", type: "search", placeholder: "Search by scenario, decision or problem…", oninput: (e) => { f.q = e.target.value; draw(); } });

  const matches = (c, skip = null) => (skip === "collection" || !f.collection || c.collection === f.collection)
    && (skip === "type" || !f.type || c.type === f.type) && (skip === "result" || !f.result || c.result === f.result)
    && (skip === "protocol" || !f.protocol || c.protocol === f.protocol)
    && (skip === "problem" || !f.problem || c.problem === f.problem)
    && (!f.q || [c.trace, c.event_id, c.scenario_title, c.collection_title, c.decision, ...c.labels, ...c.diagnostics].join(" ").toLowerCase().includes(f.q.toLowerCase()));
  // Each option shows how many listed cases it would leave; options that would leave none
  // are hidden unless selected, so "All" and a value never silently give the same list.
  const select = (key, label, options) => {
    const counts = new Map();
    for (const c of index.cases) if (matches(c, key)) counts.set(c[key], (counts.get(c[key]) || 0) + 1);
    const total = [...counts.values()].reduce((a, b) => a + b, 0);
    const shown = options.filter(([v]) => counts.get(v) || f[key] === v);
    return h("div", { class: "field" }, h("label", { for: `f-${key}` }, label),
      h("select", { id: `f-${key}`, onchange: (e) => { f[key] = e.target.value; draw(true); } },
        h("option", { value: "" }, `All (${total})`),
        shown.map(([v, t]) => h("option", { value: v, selected: f[key] === v || null }, `${t} (${counts.get(v) || 0})`))));
  };
  const draw = (focus = false) => {
    // Only the menus are rebuilt, so typing in the search field keeps focus and caret.
    const active = document.activeElement?.id;
    fill(selectsHost,
      select("result", "Verdict", [["MATCH", "Match"], ["MISMATCH", "Mismatch"], ["UNVERIFIED", "Unverified"]]),
      select("problem", "Problem found", [...new Set(index.cases.map((c) => c.problem))].sort((x, y) => (x === "None") - (y === "None") || x.localeCompare(y)).map((x) => [x, x])),
      select("type", "Execution mode", Object.entries(types)),
      select("protocol", "Protocol", [["http", "HTTP"], ["https", "HTTPS"]]),
      select("collection", "Evidence source", collections.map((c) => [c.collection, c.source === "platform-run" ? `${c.collection_title}, ${when(c.created)}` : `Saved example: ${c.collection_title}`])));
    if (focus && active) document.getElementById(active)?.focus();
    const rows = index.cases.filter((c) => matches(c));
    count.textContent = `${rows.length} of ${index.cases.length} recorded cases shown.`;
    fill(tbody, ...(rows.length ? rows.map((c) => {
      const open = () => { location.hash = `#/investigate/${encodeURIComponent(c.collection)}/${c.event_id}`; };
      return h("tr", { class: "clickable", tabindex: 0, onclick: open, onkeydown: (e) => { if (e.key === "Enter") open(); } },
        h("td", null, h("div", null, c.scenario_title), h("span", { class: "tag protocol-tag" }, c.protocol.toUpperCase())),
        h("td", { title: c.collection_title }, c.created ? [h("div", null, when(c.created)), h("span", { class: "small muted" }, "This computer")] : SOURCE_TEXT[c.source]),
        h("td", null, h("span", { class: `tag ${TYPE_CLASS[c.type]}` }, types[c.type])),
        h("td", null, h("span", { class: "decision" }, c.decision)), h("td", null, badge(c.result)),
        h("td", null, c.labels.map(humanize).join(", ") || h("span", { class: "muted" }, "\u2014")));
    }) : [h("tr", null, h("td", { colspan: 6 }, h("div", { class: "empty" }, "No case matches these filters.")))]));
    drawScope();
  };
  let scoped = null;
  async function drawScope() {
    if (scoped === f.collection) return;
    scoped = f.collection;
    if (!f.collection) {
      fill(scope, h("div", { class: "callout" }, icon("info", 18), h("p", null, "Each row is one request the system recorded. Open one to see both logs side by side and why the verifier reached its verdict. To find problems, set Verdict to Mismatch: the two logs disagree.")));
      return;
    }
    const id = f.collection;
    let data;
    try { data = await get(`/api/investigations/${encodeURIComponent(id)}`); } catch { fill(scope, null); return; }
    if (f.collection !== id) return;
    const sm = data.summary;
    fill(scope, h("section", { class: "panel" },
      h("div", { class: "panel-head" }, h("div", null, h("h2", null, data.title), h("p", null, data.source)),
        h("a", { class: "btn small", href: csvUrl(id), download: "" }, icon("export", 14), "Export CSV")),
      h("div", { class: "stat-line" }, h("div", { class: "stat" }, h("b", null, String(sm.total)), h("span", null, "cases")),
        ["MATCH", "MISMATCH", "UNVERIFIED"].map((k) => h("div", { class: "stat" }, h("b", null, String(sm.outcomes[k] ?? 0)), h("span", null, badge(k))))),
      h("div", { style: { margin: "16px 0 4px" } }, band(sm.outcomes, sm.total)),
      h("p", { class: "small muted", style: { marginTop: "8px" } }, "Counts describe this collection's records only. They are not accuracy metrics and are never research results.")));
  }

  fill(casesPane, scope, h("section", { class: "panel" },
    h("div", { class: "filters investigation-filters" }, h("div", { class: "field grow" }, h("label", { for: "f-q" }, "Search"), search), selectsHost,
      h("button", { class: "btn", type: "button", id: "reset-filters", onclick: () => { Object.keys(f).forEach(k => { f[k] = ""; }); search.value = ""; draw(); } }, "Reset filters")), count,
    h("div", { class: "table-wrap" }, h("table", null, h("thead", null, h("tr", null, ["Case", "Source", "How it was run", "Gateway", "Verdict", "Problem found"].map((x) => h("th", null, x)))), tbody))),
  index.issues.length ? h("div", { class: "callout warn" }, h("p", null, index.issues.join(" "))) : null);
  fill(incompletePane, incompleteView(index.incomplete));
  page.append(h("div", { class: "page-head" }, h("div", null, h("h1", null, "Investigation"), h("p", null, "Open a recorded case to compare what security permitted with what the independent monitor observed.")), helpButton("compare")), casesPane);
  if (!PUBLIC && index.incomplete.length) page.append(h("details", { class: "panel more", open: collectionId === "incomplete" || null }, h("summary", null, `Incomplete runs (${index.incomplete.length})`), incompletePane));
  if (!PUBLIC) page.append(h("section", { class: "panel", style: { marginTop: "16px" } }, h("h2", null, "Evidence and run records"),
    h("div", { class: "investigation-tools" },
      h("div", null, h("h3", null, "Evidence integrity"), h("p", { class: "small soft" }, "Check whether a controlled edit to a temporary evidence copy is detected. Original evidence is never changed."), h("a", { class: "btn", href: "#/investigate/integrity-test" }, icon("shield", 15), "Test evidence integrity")),
      h("div", null, h("h3", null, "Run history"), h("p", { class: "small soft" }, "Review previous demonstrations and their execution status."), h("a", { class: "btn", href: "#/run" }, "Open run history")))));

  draw();
}

function incompleteView(runs) {
  if (PUBLIC) return h("div", { class: "empty" }, h("h3", null, "Kept in local installations"), h("p", null, "Failed, cancelled, interrupted and timed-out runs keep their lifecycle records on the computer that ran them. The public site includes only validated exports."));
  if (!runs.length) return h("div", { class: "empty" }, h("h3", null, "None"), h("p", null, "Every recorded platform run produced a validated export."));
  return h("section", { class: "panel" },
    h("p", { class: "soft" }, "These runs have a lifecycle record and a retained folder but no validated evidence export, so they are not forensic cases. Their status is reported as recorded."),
    h("div", { class: "table-wrap" }, h("table", null,
      h("thead", null, h("tr", null, ["Started", "Scenario", "Mode", "Status", "Recorded reason", ""].map((x) => h("th", null, x)))),
      h("tbody", null, runs.map((r) => h("tr", null, h("td", null, when(r.created)), h("td", null, r.scenario_title), h("td", null, r.mode), h("td", null, h("span", { class: `run-status ${r.status}` }, STATUS_TEXT[r.status] || r.status)),
        h("td", null, h("span", { class: "id" }, r.error || "—")), h("td", null, h("a", { href: `#/run/${r.run_id}` }, "Open run record"))))))));
}

// Evidence integrity: what the exporter checked about the two ledger files of this case
// (export/integrity.json, hash-checked by the service). Older records have file hashes only.
const CHECK_CLASS = { VERIFIED: "ok", FAILED: "bad" };
const CHECK_WORD = { VERIFIED: "Intact", FAILED: "Problem found", UNCHAINED: "Not chained", ABSENT: "Not recorded", PARTIAL: "Partly checked" };
const PROBLEM_TEXT = {
  JOURNAL_SEQUENCE_GAP: "a journal record is missing or out of order",
  JOURNAL_CHAIN_BROKEN: "a journal record was changed after it was written",
  JOURNAL_DUPLICATE_INSERT: "an event was recorded twice",
  JOURNAL_UPDATE_WITHOUT_INSERT: "an update has no original record",
  JOURNAL_OPERATION_INVALID: "a journal record has an unknown operation",
  JOURNAL_RECORD_INVALID: "a journal record cannot be read",
  DECISION_CHANGED_AFTER_RECORDING: "a decision was changed after it was recorded",
  EVENTS_DIFFER_FROM_JOURNAL: "the event table differs from the journal",
  LEDGER_A_HAS_NO_JOURNAL: "this ledger was written before the journal existed",
  HEALTH_SEQUENCE_GAP_OR_DUPLICATE: "a health record is missing or repeated",
  HEALTH_CHAIN_BROKEN: "a health record was changed after it was written",
  OBSERVATION_WITHOUT_VALID_RECEIPT: "an observation has no valid receipt",
  RECEIPT_WITHOUT_OBSERVATION: "a receipt's observation is missing",
  LEDGER_B_HAS_NO_HEALTH_CHAIN: "this ledger has no health chain",
  NO_CHECKPOINT_FILE: "no checkpoints were recorded for this run",
  NO_CHECKPOINT_RECORDED: "the checkpoint file is empty",
  CHECKPOINT_RECORD_INVALID: "a checkpoint cannot be read",
  CHECKPOINT_CHAIN_BROKEN: "the checkpoint file was edited",
  CHECKPOINT_CONTRADICTED: "a ledger no longer matches a checkpoint taken during the run",
  LEDGER_SHORTER_THAN_CHECKPOINT: "a ledger lost records that a checkpoint had seen",
  CHECKPOINT_UNSIGNED: "a checkpoint has no signature",
  CHECKPOINT_SIGNATURE_INVALID: "a checkpoint signature does not verify",
  CHECKPOINT_MISSING_FROM_FILE: "the checkpoint file lost a checkpoint the witness holds",
  CHECKPOINT_CONTRADICTS_WITNESS: "the checkpoint file was replaced: it disagrees with the witness",
  CHECKPOINTS_NOT_WITNESSED: "some checkpoints were never countersigned by the witness",
  WITNESS_FILE_MISSING: "the witness file is missing",
  WITNESS_RECORD_INVALID: "a witness record cannot be read",
  WITNESS_SIGNATURE_INVALID: "a witness record was edited",
};
const problems = (list) => list.length ? `Problems: ${list.map((p) => PROBLEM_TEXT[p] || humanize(p).toLowerCase()).join("; ")}.` : "";
const shortHash = (x) => (x ? `${x.slice(0, 12)}…${x.slice(-8)}` : "none");

function hashTable(hashes) {
  const rows = Object.entries(hashes || {});
  if (!rows.length) return h("p", { class: "small soft" }, "No file fingerprints were recorded.");
  return h("div", { class: "table-wrap", style: { marginTop: "8px" } }, h("table", null,
    h("thead", null, h("tr", null, h("th", null, "File as acquired"), h("th", null, "SHA-256"))),
    h("tbody", null, rows.map(([path, digest]) => h("tr", null, h("td", null, mono(path)), h("td", null, h("span", { class: "id", title: digest }, shortHash(digest))))))));
}

export function integritySummary(data) {
  const r = data.integrity;
  if (!r) return "Checked by file fingerprints. This saved example predates the journal and checkpoint checks.";
  if (r.status === "UNREADABLE") return "No: the integrity record fails its own hash check.";
  if (r.status === "VERIFIED") return `Yes: both log chains are unbroken and match all ${r.checkpoints.checkpoints} checkpoints taken during the run.`;
  if (r.status === "FAILED") return "No: a log was changed after it was written (see Evidence integrity).";
  return "Partly: some checks were not available for this run (see Evidence integrity).";
}

function integrityView(data) {
  const r = data.integrity;
  const readOnly = h("p", { class: "small soft" }, "The verifier and the exporter open both ledgers read-only. The exporter copies them, fingerprints each file with SHA-256, checks them, and fails if a source file changed while it was being read. This site shows a record only if its own fingerprint still matches.");
  if (!r) {
    return h("div", null,
      h("div", { class: "callout" }, icon("info", 18), h("p", null, "This saved example was recorded before the journal and checkpoint checks were added, so it is checked by the file fingerprints taken when it was saved.")),
      h("h3", { style: { margin: "16px 0 4px" } }, "File fingerprints at export"), hashTable(data.source_hashes), readOnly);
  }
  if (r.status === "UNREADABLE") return h("div", { class: "callout bad" }, icon("info", 18), h("p", null, "The integrity record of this run does not match its manifest fingerprint, so none of its checks can be shown."));
  const check = (title, part, text) => h("div", { class: `callout ${CHECK_CLASS[part.status] || "warn"}`, style: { marginBottom: "10px" } }, icon("shield", 18),
    h("div", null, h("p", { style: { margin: 0 } }, h("strong", null, `${title}: ${CHECK_WORD[part.status]}`)), h("p", { class: "small", style: { margin: "4px 0 0" } }, text, " ", problems(part.problems))));
  const a = r.ledger_a, b = r.ledger_b, c = r.checkpoints;
  return h("div", null,
    h("p", { class: "soft small" }, "Every record in both logs is linked to the one before it by a SHA-256 fingerprint, so changing, deleting or reordering a record breaks the chain. While the run was going, the lab harness also wrote down the latest fingerprint of each chain, so a log rewritten afterwards no longer matches."),
    check("Gateway log (Ledger A)", a, a.status === "UNCHAINED" ? "" : `${a.records} append-only journal records: ${a.events} decision${a.events === 1 ? "" : "s"} and ${a.updates} completion update${a.updates === 1 ? "" : "s"}. Each decision is unchanged since it was recorded, before anything was sent. Chain head ${shortHash(a.head)}.`),
    check("Monitor log (Ledger B)", b, b.status === "UNCHAINED" ? "" : `${b.records} health records from ${b.monitor_runs} monitor run${b.monitor_runs === 1 ? "" : "s"}; ${b.observations} observed request${b.observations === 1 ? "" : "s"}, each with a matching receipt in the chain.`),
    check("Checkpoints during the run", c, c.status === "ABSENT" ? "" : `${c.checkpoints} checkpoints written by the lab harness, a different process from the monitor that writes Ledger B; all still match the ledgers.` + (c.signed == null ? "" : ` ${c.signed} of ${c.checkpoints} carry a valid Ed25519 signature, and an independent witness holds a countersigned copy of ${c.witness ? c.witness.witnessed : 0}.`)),
    h("h3", { style: { margin: "16px 0 4px" } }, "File fingerprints at export"), hashTable(r.source_hashes), readOnly,
    h("h3", { style: { margin: "16px 0 4px" } }, "What this does not prove"),
    h("ul", { class: "small" },
      h("li", null, "The chains show that records were not changed after they were written and checkpointed. They do not show that what was written was true; that is what comparing the two logs is for."),
      h("li", null, "Someone who holds the logs, the checkpoint file, the witness file and both signing keys together, or rewrites a log before the first checkpoint, would not be detected. That needs write-once storage or an outside timestamp."),
      h("li", null, "The gateway runs inside the lab harness, so Ledger A's checkpoints show when each record existed, not separate custody.")));
}

function situationFor(i, data) {
  if (data.run?.scenario_id) return data.run.scenario_id;
  if (i.scenario === "payload_divergence") return i.runtime.decision === "REDACT" ? "redaction-reversed" : "modified-after-approval";
  return SITUATION[i.scenario] || null;
}

async function casePage(page, collectionId, eventId) {
  const data = await get(`/api/investigations/${encodeURIComponent(collectionId)}`);
  const index = data.incidents.findIndex((x) => x.runtime.event_id === eventId);
  if (index < 0) {
    page.append(h("div", { class: "empty" }, h("h3", null, "Case not found in this collection"), h("a", { class: "btn", href: `#/investigate/${encodeURIComponent(collectionId)}` }, "Back to the collection")));
    return;
  }
  const i = data.incidents[index];
  const a = i.runtime, b = i.observation, v = i.verification;
  const go = (k) => { location.hash = `#/investigate/${encodeURIComponent(collectionId)}/${data.incidents[k].runtime.event_id}`; };
  const comp = i.comparison;
  const agreeFields = Object.entries(comp).filter(([, x]) => ["Agrees", "Equal", "Compatible with observed emission"].includes(x)).map(([k]) => k.toLowerCase());
  const differFields = Object.entries(comp).filter(([, x]) => ["Diverges", "Different", "Incompatible with observed emission"].includes(x)).map(([k]) => k.toLowerCase());
  const covered = coverageComplete(i);
  const facts = [
    ["What was asked", `A ${a.proposed.method} request to the ${a.proposed.endpoint_id.toLowerCase()} destination. ${a.hits.length ? `The gateway identified registered protected value${a.hits.length > 1 ? "s" : ""} ${a.hits.map((x) => x.protected_id).join(", ")}.` : "No registered protected value was identified."}`],
    ["Gateway decision", `${a.decision}: ${a.permitted ? (a.decision === "REDACT" ? "the request was allowed with the secret removed" : "the request was allowed") : "nothing was allowed"} (${humanize(a.reason).toLowerCase()}, rules ${a.policy_version}).`],
    ["What the sender reported", `${i.claim_text}${a.response_status ? ` (the server answered ${a.response_status})` : ""}. This is the sender's own report, which the monitor checks.`],
    ["What the monitor saw", b ? `A ${b.observed.method} request to the ${b.observed.endpoint_id.toLowerCase()} destination, ${i.observed_offset_s == null ? "at an unconfirmed offset" : `${i.observed_offset_s.toFixed(3)} s after the decision`}.` : i.absence_explanation],
    ["Was the monitor healthy?", covered ? `Yes, for the whole ${i.window_seconds}-second window (${i.health_records} health checks).` : `Not confirmed: ${i.diagnostic_notes.filter((d) => d.code !== "SCOPED_PROXY_ABSENCE").map((d) => d.text).join(" ") || humanize(v.evidence_status).toLowerCase()}`],
    ["Do the two logs agree?", !b ? "There is no paired monitor record to compare." : !a.permitted ? "No: the gateway allowed nothing, but the monitor saw a request leave." : differFields.length ? `No: they differ on ${differFields.join(", ")}${agreeFields.length ? ` (they agree on ${agreeFields.join(", ")})` : ""}.` : `Yes, on ${agreeFields.join(", ") || "everything compared"}.`],
    ["Are the logs intact?", integritySummary(data)],
  ];
  const logA = () => kvList([["Event ID", mono(a.event_id)], ["Trace ID", mono(a.trace_id)], ["Session", mono(a.session_id)], ["Proposed", `${a.proposed.method} ${a.proposed.endpoint_id} / ${a.proposed.route_id}`],
    ["Protected hits", a.hits.length ? a.hits.map((x) => `${x.protected_id} (${x.data_type}) from ${x.source_ref} at ${x.location}`).join("; ") : "None"],
    ["Decision", `${a.decision} (${a.reason})`], ["Policy version", a.policy_version], ["Permitted", a.permitted ? `${a.permitted.method} ${a.permitted.endpoint_id} / ${a.permitted.route_id}` : "None"],
    ["Body fingerprint", seal(a.payload_hmac)], ["Key / canonicalization", `${a.key_id} / ${a.canonicalization_version}`], ["Claim", a.claim], ["Error category", a.error_category || "None"],
    ["Response status", a.response_status ?? "None"], ["Decision time", i.recorded_utc], ["Completion time", i.completed_utc], ["Host / clock domain", `${a.host_id} / ${a.clock_domain_id}`]]);
  const logB = () => b ? kvList([["Event ID", mono(b.event_id)], ["Trace ID", mono(b.trace_id)], ["Observed", `${b.observed.method} ${b.observed.endpoint_id} / ${b.observed.route_id}`],
    ["Body fingerprint", seal(b.payload_hmac)], ["Key / canonicalization", `${b.key_id} / ${b.canonicalization_version}`], ["Request size", `${b.request_size} bytes`],
    ["Response status", b.response_status ?? "None"], ["Anomalies", b.anomalies.join(", ") || "None"], ["Request time", i.observed_utc], ["Offset from decision", `${i.observed_offset_s == null ? "Unknown" : `${i.observed_offset_s.toFixed(6)} s (monotonic)`}`],
    ["Host / clock domain", `${b.host_id} / ${b.clock_domain_id}`]]) : h("div", { class: `callout ${i.observation_withheld ? "warn" : ""}` }, icon(i.observation_withheld ? "withheld" : "info", 18), h("p", null, i.absence_explanation));
  const sub = (text) => h("h3", { style: { margin: "20px 0 8px" } }, text);
  const tabs = [
    ["compare", "Side by side", () => h("div", null, h("div", { class: "spread", style: { marginBottom: "12px" } }, h("p", { class: "soft small", style: { margin: 0 } }, "Left: what the gateway allowed (Ledger A). Right: what the monitor saw (Ledger B). The middle column is the verifier's check of each line."), helpButton("compare")), comparisonTable(i))],
    ["timing", "Timeline", () => h("div", null, h("div", { class: "spread" }, h("h3", null, "When things happened"), helpButton("timeline")), timeline(i), sub("Was the monitor watching the whole time?"), coverageList(i),
      h("p", { class: "small soft", style: { marginTop: "12px" } }, "A healthy, complete observation window supports absence of a correlated request at this proxy only."))],
    ["integrity", "Evidence integrity", () => integrityView(data)],
    ["tech", "Technical record", () => h("div", null,
      h("p", { class: "small soft" }, "Every field of both records, for an expert reader. Nothing here holds a secret value, a key or a request body."),
      sub("Gateway log (Ledger A)"), logA(), sub("Monitor log (Ledger B)"), logB(),
      sub("Body fingerprints"), h("div", { class: "spread", style: { marginBottom: "8px" } }, h("p", { class: "soft small", style: { margin: 0 } }, "Equal fingerprints mean the same body, without storing the body itself."), helpButton("hmac")), hmacExplainer(i),
      h("details", { class: "more", style: { marginTop: "16px" } }, h("summary", null, icon("chevron", 14), "The exported record (JSON)"),
        h("pre", { class: "sunken", style: { fontSize: "12px", maxHeight: "480px", overflow: "auto" } }, JSON.stringify({ runtime: a, observation: b, verification: v, window_seconds: i.window_seconds, health_records: i.health_records, monitor_generations: i.monitor_generations, observation_withheld: i.observation_withheld }, null, 2))))],
  ];
  const situation = situationFor(i, data);

  page.append(
    h("div", { class: "crumbs" }, h("a", { href: "#/investigate" }, "Investigation"), " / ", h("a", { href: `#/investigate/${encodeURIComponent(collectionId)}` }, data.title), ` / Case ${index + 1} of ${data.incidents.length}`),
    h("div", { class: "page-head" },
      h("div", null, h("h1", null, i.scenario_title), h("p", null, i.verdict_sentence),
        h("div", { class: "row", style: { marginTop: "12px" } }, h("span", { class: "tag" }, data.kind === "historical" ? "Saved example run" : `Run on this computer, ${when(data.run?.created)}`), h("span", { class: "tag" }, i.display_origin), h("span", { class: "tag" }, i.protocol.toUpperCase()))),
      h("div", { class: "stack verdict-side" }, h("div", null, h("span", { class: "muted small" }, "Gateway "), h("span", { class: "decision" }, a.decision)), h("div", null, badge(v.result, true)))),
    h("section", { class: "panel" }, h("h2", { style: { marginBottom: "4px" } }, "The case in four questions"),
      h("p", { class: "small soft", style: { marginBottom: "12px" } }, "Each answer comes from the recorded evidence. The comparison and details below explain the conclusion."),
      h("ol", { class: "case-facts" }, [["What did the AI or test attempt?", facts[0][1]], ["What did security permit?", `${facts[1][1]} ${facts[2][1]}`], ["What did the monitor observe?", `${facts[3][1]} ${facts[4][1]}`], ["What can the investigator conclude?", `${i.verdict_sentence} ${facts[6][1]}`]].map(([k, text]) => h("li", null, h("span", { class: "k" }, k), h("span", null, text))))),
    h("section", { class: "panel" }, h("h2", null, "Compare Ledger A and Ledger B"), tabs[0][2]()),
    ...tabs.slice(1).map(([id, label, render]) => h("details", { class: "panel more", open: id === "integrity" || null }, h("summary", null, icon("chevron", 14), label), h("div", { style: { marginTop: "12px" } }, render(), id === "integrity" && !PUBLIC ? h("a", { class: "btn", href: "#/investigate/integrity-test" }, "Test integrity on a temporary copy") : null))),
    h("section", { class: "panel" }, h("h2", { style: { marginBottom: "16px" } }, "Conclusion"),
      h("div", { class: "concl" },
        h("div", null, h("h3", { style: { marginBottom: "8px" } }, `Why the verdict is ${v.result}`), h("ul", null, i.why.map((x) => h("li", null, x)), i.findings.map((x) => h("li", null, x.text)))),
        h("div", null, h("h3", { style: { marginBottom: "8px" } }, "What this does not prove"), h("ul", null, i.limits.map((x) => h("li", null, x)), h("li", null, "A source reference is a registry association, not the model's reasoning."))))),
    h("div", { class: "spread case-nav" },
      h("button", { class: "btn", type: "button", disabled: index === 0 || null, onclick: () => go(index - 1) }, "Previous case"),
      h("div", { class: "row" },
        situation ? h("a", { class: "btn ghost", href: `#/lab/${situation}/replay/${encodeURIComponent(collectionId)}/${a.event_id}` }, icon("play", 14), "Replay demonstration") : null,
        h("button", { class: "btn ghost", type: "button", onclick: () => window.print() }, icon("export", 14), "Print or save as PDF")),
      h("button", { class: "btn", type: "button", disabled: index === data.incidents.length - 1 || null, onclick: () => go(index + 1) }, "Next case")));

}
