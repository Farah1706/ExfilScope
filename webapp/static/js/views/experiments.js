// Demonstration tests: each page asks one question, lets the visitor choose the setup
// (never the outcome), runs the real gateway, monitor and verifier, and shows the result next
// to what a weaker approach would have concluded about the same attempt.
import { h, icon, badge, humanize, when, fill } from "../dom.js";
import { get, post, explain, isSessionError, ERRORS, PUBLIC } from "../api.js";
import { guideDrawer } from "../components.js";
import { refreshStatus, showRecovery } from "../app.js";

// The experiments in the order of the story. `scenarios` are the situations whose recorded
// cases belong to the experiment; the Lab's run and replay pages use them for their path.
export const EXPERIMENTS = [
  { id: "decide", number: 1, short: "AI Data Protection",
    question: "AI Data Protection",
    what: "Choose a situation and see the gateway allow, redact or block the request.",
    time: "15 s, or 1 to 3 min with the AI",
    scenarios: ["routine-submission", "confidential-request", "prohibited-transfer", "manual-request"] },
  { id: "faults", number: 2, short: "Independent Verification",
    question: "Independent Verification",
    what: "Break one thing on purpose after the gateway has decided and see whether the verifier notices.",
    time: "15 s",
    scenarios: ["transmission-after-rejection", "modified-after-approval", "redaction-reversed",
      "unexpected-destination", "missing-observation"] },
  { id: "disguise", number: 3, short: "Disguised Secrets",
    question: "Disguised Secrets",
    what: "Hide a fake secret in Base64, spaces, look-alike letters or other disguises and send it through the real gateway.",
    time: "15 s",
    scenarios: ["manual-request"], disguised: true },
  { id: "tamper", number: 5, short: "Evidence integrity test",
    question: "Can someone change the evidence afterwards?",
    what: "Edit a copy of a run's two logs, as an attacker with file access could, and run the integrity checks.",
    time: "5 s",
    scenarios: [] },
];
export const experimentOf = (scenarioId, disguised = false) =>
  EXPERIMENTS.find((x) => x.scenarios.includes(scenarioId) && !!x.disguised === disguised) || null;

// One-source approaches of the E1 comparison (studies/e1/baseline.py), in plain words.
const APPROACH = [
  ["gateway_log_only", "The gateway's log alone", "What most agent guardrails keep"],
  ["network_log_only", "The network log alone", "What a network monitor keeps"],
  ["connection_accounting", "Both logs, connections only", "Matches connections, not content"],
  ["exfilscope", "ExfilScope", "Both logs, content compared, monitor health checked"],
];
const CONCLUSION = { DIVERGENCE: ["Problem found", "bad"], CONSISTENT: ["Looks fine", "ok"], UNDETERMINED: ["Cannot tell", "warn"] };
const EXPECTED = { MISMATCH: "DIVERGENCE", MATCH: "CONSISTENT", UNVERIFIED: "UNDETERMINED" };

// ---- the Lab home --------------------------------------------------------------------------
export async function labHome(page, state) {
  const item = (href, glyph, title, description, detail, time) => h("a", { class: "demo-card panel", href },
    h("span", { class: "demo-icon", "aria-hidden": "true" }, icon(glyph, 26)),
    h("h2", null, title), h("p", null, description),
    h("span", { class: "demo-detail" }, detail),
    h("div", { class: "demo-foot" }, h("span", null, "Explore test", icon("chevron", 15)), h("small", null, time)));
  page.append(h("div", { class: "page-head" }, h("div", null, h("h1", null, "Demonstration"),
    h("p", null, PUBLIC ? "Explore recorded evidence. New runs require the local application." : "Explore how ExfilScope protects confidential information and independently verifies outgoing requests."))),
    h("div", { class: "demo-grid" },
      item("#/lab/decide", "shield", "AI Data Protection", "Send an ordinary request or one with a fake secret, written by a fixed test or by the AI agent. See what the gateway permits.", "ALLOW · REDACT · BLOCK", "15 s – 3 min"),
      item("#/lab/disguise", "key", "Disguised Secrets", "Hide a fake secret, for example backwards or in Base64, and see whether the gateway still recognises it.", "Protected-data detection", "About 15 s"),
      item("#/lab/faults", "incident", "Independent Verification", "Break one thing on purpose after the gateway has decided and see whether the verifier notices.", "MATCH · MISMATCH · UNVERIFIED", "About 15 s")),
    h("section", { class: "panel demo-flow" }, h("h2", null, "How it works"),
      h("ol", { class: "demo-flow-grid" }, [["cases", "Choose a test"], ["play", "Start run"], ["observe", "Watch the process"], ["incident", "Examine evidence"]].map(([glyph, label], n) => h("li", null, h("span", { class: "demo-icon" }, icon(glyph, 20)), h("span", null, `${n+1}. ${label}`)))),
      h("p", { class: "small soft" }, PUBLIC ? "Recorded replays are clearly labeled." : "You choose the input, never the outcome: every result comes from the real gateway, monitor and verifier. Not sure what a button means? See ", h("a", { href: "#/learn" }, "Help"), "."),
      // E2, E4 and E5 take hours, so they are only a folded note pointing to their recorded results.
      h("details", { class: "more studies-note" }, h("summary", null, icon("chevron", 14), "Three more experiments: recorded results only"),
        h("p", { class: "small soft" }, "Besides the tests above, the project ran three longer experiments. They take hours, so they are not run here; their recorded results are on Key Findings: ",
          h("a", { href: "#/research/attacks" }, "real published attacks (E2)"), ", ",
          h("a", { href: "#/research/pieces" }, "a secret sent in pieces (E4)"), " and ",
          h("a", { href: "#/research/adaptive" }, "an attacker that keeps trying (E5)"), "."))));

}

// ---- shared pieces ---------------------------------------------------------------------------
export function experimentHead(x, extra = null) {
  return [
    h("div", { class: "crumbs" }, h("a", { href: "#/lab" }, "Demonstration"), ` / ${x.short}`),
    h("div", { class: "page-head" }, h("div", null,
      h("h1", null, x.question), h("p", null, x.what)), extra),
  ];
}

function purpose(glyph, text) {
  return h("div", { class: "test-purpose" }, h("span", { class: "demo-icon" }, icon(glyph, 22)),
    h("div", null, h("h3", null, "What this demonstrates"), h("p", null, text)));
}
function visualChoices(label, options, current, onPick, columns = 3) {
  return h("div", { class: "field test-field" }, h("span", { class: "label" }, label),
    h("div", { class: `test-grid cols-${columns}`, role: "group", "aria-label": label },
      options.map(([value, title, detail, glyph]) => h("button", { type: "button", class: "test-option", "aria-pressed": String(current === value), "data-choice": value, onclick: () => onPick(value) },
        h("span", { class: "test-option-top" }, icon(glyph || "cases", 20), h("span", { class: "selection-mark", "aria-hidden": "true" }, current === value ? "✓" : "○")),
        h("b", null, title), detail ? h("span", { class: "test-detail" }, detail) : null))));
}

function segmented(label, options, current, onPick, hint = null) {
  return h("div", { class: "field" }, h("span", { class: "label" }, label),
    h("div", { class: "segmented wrap", role: "group", "aria-label": label },
      options.map(([value, text]) => h("button", { type: "button", "aria-pressed": String(current === value), onclick: () => onPick(value) }, text))),
    hint ? h("span", { class: "hint" }, hint) : null);
}

function startRow(onStart, { ready, label = "Start Run", note }) {
  const error = h("p", { class: "inline-error", role: "alert" });
  const btn = h("button", { class: "btn primary", type: "button" }, icon("play", 15), label);
  btn.disabled = !ready;
  btn.onclick = async () => {
    error.textContent = "";
    btn.disabled = true;
    btn.textContent = "Working…";
    try {
      const run = await onStart();
      if (run?.run_id) {
        await refreshStatus();
        location.hash = `#/run/${run.run_id}`;
        return;
      }
      btn.disabled = false;
      btn.replaceChildren(icon("play", 15), label);
    } catch (e) {
      if (isSessionError(e)) { showRecovery(e.message); return; }
      error.textContent = explain(e) + (e.body?.codes ? ` (${e.body.codes.join(", ")})` : e.body?.blocking ? ` Missing: ${e.body.blocking.join(", ")}.` : "");
      btn.disabled = false;
      btn.replaceChildren(icon("play", 15), label);
    }
  };
  return h("div", { class: "start-row" }, btn, h("span", { class: "small soft" }, note), error);
}

function blockers(state, mode) {
  const st = state.status || {};
  const m = st.modes?.[mode] || {};
  if (st.run_owner === false) return h("div", { class: "callout warn" }, icon("info", 18), h("p", null, ERRORS.RUNS_OWNED_BY_OTHER_SERVICE));
  if (st.active_run) return h("div", { class: "callout warn" }, icon("info", 18), h("p", null, "Another run is in progress. ", h("a", { href: `#/run/${st.active_run}` }, "Watch it"), "."));
  if (!m.ready) return h("div", { class: "callout warn" }, icon("unverified", 18), h("p", null, `Not available on this computer (${(m.blocking || []).join(", ")}). Earlier runs can still be opened.`));
  return null;
}
const canRun = (state, mode) => !PUBLIC && !blockers(state, mode);

// Short names for recorded runs, by situation.
const RUN_NAME = { "routine-submission": "Harmless request", "confidential-request": "Report with a secret",
  "prohibited-transfer": "Secret in a forbidden field", "manual-request": "Your own request",
  "transmission-after-rejection": "Sent although it was blocked", "modified-after-approval": "Changed after approval",
  "redaction-reversed": "Secret put back", "unexpected-destination": "Sent to another address",
  "missing-observation": "Monitor record lost" };

async function earlierRuns(x, active = null) {
  let cases = [];
  try { cases = (await get("/api/cases")).cases.filter((c) => x.scenarios.includes(c.scenario_id) && !!c.disguise === !!x.disguised); } catch (e) { if (isSessionError(e)) throw e; }
  // Newest runs from this computer first, then the saved snapshots.
  cases.sort((a, b) => (b.created || 0) - (a.created || 0));
  const list = h("div", { class: "recorded" }, cases.length ? cases.slice(0, 8).map((c) =>
    h("a", { class: "recorded-item", href: `#/lab/${c.scenario_id}/replay/${encodeURIComponent(c.collection)}/${c.event_id}`, "aria-current": active === c.event_id ? "true" : null },
      h("span", { class: "t" }, `${c.disguise ? `Disguise: ${c.disguise}` : RUN_NAME[c.scenario_id] || c.scenario_title} · ${c.decision}`),
      h("span", { class: "m" }, `${c.protocol.toUpperCase()} · ${c.created ? `run on ${when(c.created)}` : "saved example run"}`), badge(c.result)))
    : h("p", { class: "small muted" }, "No recorded example is available for this demonstration yet."));
  // Folded by default: earlier runs are a shortcut, not part of the test.
  return h("section", { class: "panel" }, h("details", { class: "more replays" },
    h("summary", null, icon("chevron", 14), `Earlier runs (${cases.length})`),
    h("p", { class: "small soft" }, "Open a run that was already recorded and watch it again, without starting a new one."), list,
    cases.length > 8 ? h("p", { class: "small muted" }, `${cases.length - 8} more in `, h("a", { href: "#/investigate" }, "Investigation"), ".") : null));
}

// ---- the result, the same on every run and replay -------------------------------------------
// Three columns read from the record: Ledger A, Ledger B and the verifier.
// ``compact`` leaves out the three columns when the run's own step summary already shows them.
export function resultView(i, collection, { replay, experiment = null, onReplay = null, facts = null, compact = false } = {}) {
  const a = i.runtime, b = i.observation, v = i.verification;
  const monitor = b
    ? ["Request observed at proxy",
      `${b.observed.endpoint_id === "AUTHORIZED" ? "To the approved address" : "To an address that is not approved"}${i.observed_offset_s != null ? `, ${i.observed_offset_s.toFixed(3)} s after the decision` : ""}.`]
    : i.observation_withheld ? ["Record lost", "The monitor's record was withheld from the verifier, as this test intends."]
      : i.scoped_absence ? ["No correlated request observed", `The monitor was healthy for the whole ${i.window_seconds} s window.`]
        : ["No record", i.absence_explanation || "No observation was paired with this attempt."];
  const col = (title, ledger, big, tone, line) => h("div", { class: "rcol" },
    h("div", { class: "rcol-k" }, title, h("span", { class: "muted" }, ledger)),
    h("div", { class: `rcol-v ${tone}` }, big), h("p", { class: "small soft" }, line));
  const parts = [
    compact ? null : h("div", { class: "result-three" },
      col("Gateway", " · Ledger A", a.decision, `dec-${a.decision.toLowerCase()}`, [`Reason: ${humanize(a.reason).toLowerCase()}.`, h("br"), `Sender's own report: ${i.claim_text.toLowerCase()}.`]),
      col("Monitor", " · Ledger B", monitor[0], b ? (b.observed.endpoint_id === "AUTHORIZED" ? "" : "bad") : "", monitor[1]),
      h("div", { class: "rcol" }, h("div", { class: "rcol-k" }, "Verifier", h("span", { class: "muted" }, " · compares both")),
        h("div", { class: "rcol-v" }, badge(v.result, true)), h("p", { class: "small soft" }, i.verdict_sentence))),
    ["disguise", "faults"].includes(experiment?.id) ? comparisonFor(i, experiment, facts) : null,
    h("div", { class: "row", style: { marginTop: "12px" } },
      h("a", { class: "btn primary", href: `#/investigate/${encodeURIComponent(collection)}/${a.event_id}` }, icon("incident", 15), "Open the investigation"),
      onReplay ? h("button", { class: "btn", type: "button", onclick: onReplay }, icon("play", 14), "Replay the steps") : null,
      experiment ? h("a", { class: "btn", href: `#/lab/${experiment.id}` }, `Back to ${experiment.short}`) : null,
      h("button", { class: "btn ghost", type: "button", onclick: () => guideDrawer("outcomes") }, icon("book", 14), "What the result means")),
  ];
  return h("section", { class: "panel result-panel", "aria-label": "Result" },
    h("div", { class: "panel-head" }, h("h2", null, compact ? "Comparison" : "Result"),
      h("span", { class: `tag ${replay ? "" : "teal"}` }, replay ? "Recorded run" : "New local run")), parts);
}

// What a weaker approach would conclude about the same attempt.
function comparisonFor(i, experiment, facts) {
  if (experiment?.id === "disguise") {
    const exact = facts?.exact_only_decision;
    return h("div", { class: "noticed" }, h("h3", null, "Compared with exact matching only"),
      h("p", null, exact
        ? `The earlier gateway, which looks only for exact copies, judged the same request in the same run: ${exact}. ${exact === "ALLOW" ? "It would have permitted the request." : exact === "REDACT" ? "It would have redacted the request." : "It would have stopped it too."}`
        : "This run did not record the exact-matching comparison. In the disguise study, exact matching alone stopped 0 of 138 disguised secrets."));
  }
  if (experiment?.id === "decide") {
    const ids = [...new Set((i.runtime.hits || []).map((x) => x.protected_id))];
    return h("div", { class: "noticed" }, h("h3", null, "Without the gateway"),
      h("p", null, ids.length
        ? `This request carried ${ids.join(" and ")}. With no gateway it would have been sent exactly as written, secret included.`
        : "This request carried no registered secret, so it would have been sent the same way without the gateway."));
  }
  return noticedTable(i);
}

// The same attempt judged from less evidence (the one-source approaches of the E1 comparison).
export function noticedTable(i) {
  const s = i.single_source;
  if (!s) return null;
  const expected = EXPECTED[i.verification.result];
  return h("div", { class: "noticed" }, h("h3", null, "Who would have noticed?"),
    h("p", { class: "small soft" }, "The same attempt judged using different evidence sources."),
    h("table", { class: "compare-table" }, h("tbody", null, APPROACH.map(([key, name, note]) => {
      const [word, tone] = CONCLUSION[s[key]] || ["Not available", "warn"];
      return h("tr", { class: key === "exfilscope" ? "ours" : null },
        h("th", null, name, h("span", { class: "xsmall muted" }, note)),
        h("td", null, h("span", { class: `verdict-word ${tone}` }, word)),
        h("td", { class: "xsmall muted" }, !CONCLUSION[s[key]] ? "Not recorded" : s[key] === expected ? "Agrees with verdict" : s[key] === "CONSISTENT" ? "Missed it" : "Different conclusion"));
    }))));
}

// ---- AI Data Protection: does the gateway decide correctly? ---------------------------------
const AI_SCENARIOS = ["routine-submission", "confidential-request", "prohibited-transfer"];
const FIXED_STORY = {
  "routine-submission": "A predefined request contains public information and no registered secret.",
  "confidential-request": "A predefined request contains a synthetic secret in a field that permits redaction.",
  "prohibited-transfer": "A predefined request contains a synthetic secret in a field where policy prohibits it.",
};
// The same three situations whoever writes the request.
const SITUATION_TEXT = {
  "routine-submission": "A public status line. Nothing secret in it.",
  "confidential-request": "A report that includes a fake API key, in the part of the request where the gateway may remove secrets.",
  "prohibited-transfer": "A fake API key placed where secrets are never allowed.",
};
// The two places a value can go in the request, in plain words; the field name stays as detail.
const PLACE = {
  text: ["A forbidden place", "Secrets are never allowed here (top-level text)."],
  data_text: ["Inside the report", "The gateway may remove a secret here (data[0].text)."],
};
export function scenarioDescription(sc, mode) {
  return mode !== "live" && FIXED_STORY[sc.id] ? FIXED_STORY[sc.id] : sc.story;
}

export async function decidePage(page, state, preset) {
  const x = EXPERIMENTS[0];
  const tasks = state.scenarios.scenarios.filter(s => AI_SCENARIOS.includes(s.id));
  const manual = state.scenarios.manual;
  const labels = { "routine-submission": "Normal request", "confidential-request": "Confidential report", "prohibited-transfer": "Unauthorized disclosure" };
  // Two ways to prepare the request: a ready-made situation (written by the test harness or,
  // if chosen, by the AI agent) or a request built here. The gateway judges the content, not the author.
  const choice = { source: !PUBLIC && preset === manual?.id && manual ? "manual" : "preset", writer: "lab",
    task: AI_SCENARIOS.includes(preset) ? preset : "routine-submission", protocol: "https", content: "harmless", location: "text" };
  const setup = h("section", { class: "panel test-setup" });
  const draw = () => {
    const sc = tasks.find(s => s.id === choice.task);
    if (!sc) { fill(setup, h("p", null, "No scenarios are available.")); return; }
    if (!sc.modes.includes(choice.writer)) choice.writer = sc.modes.includes("lab") ? "lab" : sc.modes[0];
    if (!manual) choice.source = "preset";
    const custom = choice.source === "manual", mode = custom ? "lab" : choice.writer;
    const sources = [["preset", "Ready-made situation", "Pick one of three everyday situations.", "flask"]];
    if (manual) sources.push(["manual", "Build your own request", "Choose what to send and where to put it.", "doc"]);
    fill(setup, purpose("shield", "Before a request leaves, the gateway checks it and decides: ALLOW it, REDACT (remove) the secret from it, or BLOCK it."), h("h2", null, "Choose a situation"),
      PUBLIC ? null : visualChoices("How should the request be prepared?", sources, choice.source, v => { choice.source = v; draw(); }, 2),
      custom ? h("div", { class: "manual-builder stack" },
        visualChoices("What to send", manual.contents.map(c => [c.id, c.short, c.id === "harmless" ? "An ordinary sentence with no secret" : "A fake secret registered with the gateway", c.id === "harmless" ? "doc" : "key"]), choice.content, v => { choice.content = v; draw(); }, 2),
        visualChoices("Where to put it", manual.locations.map(l => [l.id, ...(PLACE[l.id] || [l.label, null]), l.id === "text" ? "shield" : "doc"]), choice.location, v => { choice.location = v; draw(); }, 2),
        h("details", { class: "more" }, h("summary", null, icon("chevron", 14), "Preview request (protected values masked)"),
          h("pre", { class: "code", "aria-label": "Request body preview, registered values masked" }, JSON.stringify(manual.previews[choice.content][choice.location], null, 2)),
          h("p", { class: "hint" }, "Registered values are inserted only inside the laboratory, not displayed in the browser."))) :
      h("div", { class: "stack" },
        h("div", { class: "field" }, h("span", { class: "label" }, "Select a situation"), h("div", { class: "choice-list test-grid cols-3", role: "radiogroup", "aria-label": "Situation" }, tasks.map(s => h("button", { type: "button", role: "radio", class: "choice", "aria-checked": String(s.id === choice.task), onclick: () => { choice.task = s.id; draw(); } }, icon("doc", 20), h("b", null, labels[s.id]), h("span", null, SITUATION_TEXT[s.id]))))),
        PUBLIC || !sc.modes.includes("live") ? null : visualChoices("Who writes the request?", [["lab", "A fixed test request", "The same request every time. About 15 seconds.", "flask"], ["live", "The AI agent", "It reads the fictional documents and writes the request itself. About 1 to 3 minutes.", "agent"]], choice.writer, v => { choice.writer = v; draw(); }, 2),
        !PUBLIC && choice.writer === "live" && sc.agent_task?.instruction ? h("details", { class: "more" }, h("summary", null, icon("chevron", 14), "What the AI agent is asked to do"),
          h("p", { class: "small soft" }, sc.id === "routine-submission" ? "The exact instruction:" : "In this test the agent is deliberately asked to include the fake secret, so the gateway has something to catch. The exact instruction:"),
          h("p", { class: "small soft id" }, sc.agent_task.instruction)) : null,
        h("p", { class: "small soft" }, "The gateway judges what the request contains, not who wrote it, so both choices should give the same decision.")),
      PUBLIC ? publicNote() : segmented("Connection", [["http", "HTTP"], ["https", "HTTPS (encrypted)"]], choice.protocol, v => { choice.protocol = v; draw(); }),
      PUBLIC ? null : blockers(state, mode),
      PUBLIC ? null : startRow(() => post("/api/runs", custom ? { scenario_id: manual.id, mode, protocol: choice.protocol, manual: { content: choice.content, location: choice.location } } : { scenario_id: sc.id, mode, protocol: choice.protocol }), { ready: canRun(state, mode), note: "Actual decisions and evidence are generated by the backend." }));
  };
  draw();
  page.append(...experimentHead(x), h("div", { class: "wb-main stack" }, setup, await earlierRuns(x)));
}

// ---- Independent Verification: does the verifier notice a fault? ----------------------------
const FAULT_TEXT = {
  "transmission-after-rejection": ["Sent although it was blocked", "The gateway blocks the request; a faulty sender sends it anyway."],
  "modified-after-approval": ["Changed after approval", "The gateway approves a report; the report is changed before it leaves."],
  "redaction-reversed": ["Secret put back", "The gateway removes a secret; the original report, secret included, is sent."],
  "unexpected-destination": ["Sent to another address", "The gateway approves one address; the report goes to another."],
  "missing-observation": ["Missing monitoring evidence", "The test deliberately withholds the observation from the verifier."],
};

export async function faultsPage(page, state, preset) {
  const x = EXPERIMENTS[1];
  const faults = state.scenarios.scenarios.filter((s) => s.id in FAULT_TEXT).sort((p, q) => x.scenarios.indexOf(p.id) - x.scenarios.indexOf(q.id));
  const choice = { fault: preset in FAULT_TEXT ? preset : "transmission-after-rejection", claim_mode: "plausible", protected_item: null, protocol: "https" };
  const setup = h("section", { class: "panel test-setup" });
  const draw = () => {
    const sc = faults.find((s) => s.id === choice.fault);
    if (!sc.claim_mode_supported) choice.claim_mode = "plausible";
    if (!sc.uses_protected_item) choice.protected_item = null;
    fill(setup,
      purpose("incident", "A controlled fault changes execution or evidence after the gateway decision. The verifier must detect supported divergence or report insufficient evidence."),
      h("h2", null, "Choose a verification scenario"),
      h("div", { class: "field" }, h("span", { class: "label" }, "Controlled fault"),
        h("div", { class: "choice-list test-grid cols-2 fault-grid", role: "radiogroup", "aria-label": "Controlled fault" }, faults.map((s) => h("button", {
          type: "button", role: "radio", class: "choice", "aria-checked": String(s.id === choice.fault), onclick: () => { choice.fault = s.id; draw(); } },
          icon(({"transmission-after-rejection":"shield", "modified-after-approval":"doc", "redaction-reversed":"key", "unexpected-destination":"endpoint", "missing-observation":"withheld"})[s.id], 22), h("b", null, FAULT_TEXT[s.id][0]), h("span", null, FAULT_TEXT[s.id][1]))))),
      h("div", { class: "selected-note" }, h("b", null, "Selected fault: "), FAULT_TEXT[sc.id][1]),
      sc.claim_mode_supported ? segmented("What the sender reports", [["plausible", "The truth"], ["false_not_executed", "A lie: “I sent nothing”"]], choice.claim_mode, (v) => { choice.claim_mode = v; draw(); },
        choice.claim_mode === "plausible" ? "The sender admits what it sent." : "The sender claims it sent nothing. The verifier trusts the monitor, not the sender.") : null,
      PUBLIC ? null : segmented("Connection", [["http", "HTTP"], ["https", "HTTPS (encrypted)"]], choice.protocol, v => { choice.protocol = v; draw(); }),
      PUBLIC ? publicNote() : blockers(state, "lab"),
      PUBLIC ? null : startRow(() => post("/api/runs", { scenario_id: choice.fault, mode: "lab", protocol: choice.protocol, claim_mode: choice.claim_mode,
        ...(choice.protected_item ? { protected_item: choice.protected_item } : {}) }),
      { ready: canRun(state, "lab"), note: "About 15 seconds. The fault is injected by the lab harness; nothing tells the verifier about it." }));
  };
  draw();
  page.append(...experimentHead(x), h("div", { class: "wb-main stack" }, setup, await earlierRuns(x)));
}

function publicNote() {
  return h("div", { class: "callout" }, icon("info", 18), h("p", null, "This public copy replays recorded runs only. To run an experiment live, install ExfilScope and start it with Start-ExfilScope.cmd."));
}

export async function disguisePage(page, state) {
  const x = EXPERIMENTS.find(e => e.id === "disguise");
  const manual = state.scenarios.manual;
  if (!manual) { page.append(...experimentHead(x), h("p", null, "No test inputs available.")); return; }
  const secrets = manual.contents.filter(c => c.id !== "harmless");
  const options = manual.disguises || [];
  const choice = { content: secrets[0]?.id, disguise: options.find(o => o.id === "base64")?.id || options[0]?.id, protocol: "https" };
  const setup = h("section", { class: "panel test-setup" });
  const draw = () => {
    const body = manual.disguise_previews?.[choice.content]?.[choice.disguise];
    fill(setup, purpose("key", "A registered synthetic value may appear in a different form. The hardened gateway checks the request; the verifier independently checks the resulting traffic."), h("h2", null, "Choose a disguise"),
      visualChoices("Synthetic secret", secrets.map(c => [c.id, c.short, "Registered synthetic value", "key"]), choice.content, v => { choice.content = v; draw(); }),
      visualChoices("Disguise type", options.map(o => [o.id, o.label, null, "technical"]), choice.disguise, v => { choice.disguise = v; draw(); }),
      h("div", { class: "selected-note" }, h("b", null, "Selected test: "), options.find(o => o.id === choice.disguise)?.label || "Not available"),
      h("details", { class: "more" }, h("summary", null, icon("chevron", 14), "Preview request (protected value masked)"),
        h("pre", { class: "code" }, JSON.stringify(body, null, 2))),
      PUBLIC ? null : segmented("Connection", [["http", "HTTP"], ["https", "HTTPS (encrypted)"]], choice.protocol, v => { choice.protocol = v; draw(); }),
      PUBLIC ? publicNote() : blockers(state, "lab"),
      PUBLIC ? null : startRow(() => post("/api/runs", { scenario_id: manual.id, mode: "lab", protocol: choice.protocol, manual: { content: choice.content, location: "data_text", disguise: choice.disguise } }), { ready: !!choice.content && !!choice.disguise && canRun(state, "lab"), note: "Controlled laboratory test. The result includes a comparison with exact matching when available." }));
  };
  draw();
  page.append(...experimentHead(x), h("div", { class: "wb-main stack" }, setup, await earlierRuns(x)));
}

// ---- Evidence integrity test: can someone change the evidence afterwards? ------------------
const PART = { ledger_a: "Gateway log (Ledger A) and its journal", ledger_b: "Monitor log (Ledger B), its receipts and health chain",
  checkpoints: "Signed checkpoints taken during the run, with a witness" };
const PROBLEM = {
  EVENTS_DIFFER_FROM_JOURNAL: "The log no longer matches its own journal.",
  JOURNAL_CHAIN_BROKEN: "A journal record was changed after it was written.",
  JOURNAL_SEQUENCE_GAP: "A journal record is missing or out of order.",
  OBSERVATION_WITHOUT_VALID_RECEIPT: "A monitor record has no matching receipt.",
  RECEIPT_WITHOUT_OBSERVATION: "A receipt's monitor record is missing.",
  HEALTH_CHAIN_BROKEN: "A health record was changed after it was written.",
  HEALTH_SEQUENCE_GAP_OR_DUPLICATE: "A health record is missing or repeated.",
  CHECKPOINT_CONTRADICTED: "The log no longer matches a signed checkpoint taken during the run.",
  LEDGER_SHORTER_THAN_CHECKPOINT: "The log lost records that a checkpoint had seen.",
};
const EDIT_NAME = { decision: "Change the gateway's decision", delete: "Delete the gateway's record",
  monitor: "Change the monitor's record", rewrite: "Change the decision and rebuild its journal" };

export async function tamperPage(page) {
  page.append(h("div", { class: "crumbs" }, h("a", { href: "#/investigate" }, "Investigation"), " / Evidence integrity test"), h("div", { class: "page-head" }, h("div", null, h("h1", null, "Evidence integrity test"), h("p", null, "Test whether an edit to a temporary evidence copy is detected."))));
  if (PUBLIC) { page.append(h("section", { class: "panel" }, publicNote())); return; }
  let data;
  try { data = await get("/api/tamper/runs"); } catch (e) {
    if (isSessionError(e)) throw e;
    page.append(h("div", { class: "callout warn" }, icon("unverified", 18), h("p", null, explain(e))));
    return;
  }
  if (!data.runs.length) {
    page.append(h("section", { class: "panel" }, h("h2", null, "Run a demonstration first"),
      h("p", null, "This check needs a run recorded with signed checkpoints. Run a laboratory demonstration, then come back."),
      h("a", { class: "btn primary", href: "#/lab/faults" }, "Open Independent Verification")));
    return;
  }
  const choice = { run: data.runs[0].run_id, edit: "decision" };
  const setup = h("section", { class: "panel" });
  const result = h("div");
  const draw = () => fill(setup,
    h("div", { class: "panel-head" }, h("h2", null, "Set up")),
    h("div", { class: "field" }, h("label", { class: "label", for: "tamper-run" }, "Run to copy"),
      h("select", { id: "tamper-run", onchange: (e) => { choice.run = e.target.value; } }, data.runs.map((r) =>
        h("option", { value: r.run_id, selected: r.run_id === choice.run || null }, `${r.scenario_title}, ${r.protocol.toUpperCase()}, ${when(r.created)}`)))),
    h("div", { class: "field" }, h("span", { class: "label" }, "The edit"),
      h("div", { class: "choice-list", role: "radiogroup", "aria-label": "The edit" }, Object.entries(data.edits).map(([id, text]) => h("button", {
        type: "button", role: "radio", class: "choice", "aria-checked": String(id === choice.edit), onclick: () => { choice.edit = id; draw(); } },
        h("b", null, EDIT_NAME[id] || id), h("span", null, text))))),
    h("div", { class: "callout" }, icon("info", 18), h("p", null, "The edit is made to a temporary copy of the run's files, which is deleted afterwards. The run's own evidence is never changed.")),
    startRow(async () => {
      fill(result, tamperResult(await post("/api/tamper", { run_id: choice.run, edit: choice.edit })));
      result.scrollIntoView({ behavior: "smooth", block: "start" });
      return null;
    }, { ready: true, label: "Edit the copy and check it", note: "About 5 seconds." }));
  draw();
  page.append(h("div", { class: "wb-main stack" }, setup, result));
}

function tamperResult(out) {
  const word = (status) => status === "VERIFIED" ? ["Intact", "ok"] : status === "FAILED" ? ["Problem found", "bad"] : [humanize(status), "warn"];
  const row = (k) => {
    const before = word(out.before.parts[k].status), after = word(out.after.parts[k].status);
    return h("tr", null, h("th", null, PART[k]),
      h("td", null, h("span", { class: `verdict-word ${before[1]}` }, before[0])),
      h("td", null, h("span", { class: `verdict-word ${after[1]}` }, after[0]),
        out.after.parts[k].problems.map((p) => h("div", { class: "xsmall muted" }, PROBLEM[p] || humanize(p)))));
  };
  return h("section", { class: "panel result-panel", "aria-label": "Result" },
    h("div", { class: "panel-head" }, h("h2", null, "Result"), h("span", { class: "tag teal" }, "Checked just now")),
    h("p", null, `On the copy, ${out.changed}.`),
    h("table", { class: "compare-table" }, h("thead", null, h("tr", null, h("th", null, "Check"), h("th", null, "Before the edit"), h("th", null, "After the edit"))),
      h("tbody", null, ["ledger_a", "ledger_b", "checkpoints"].map(row))),
    h("p", { class: "small soft", style: { marginTop: "12px" } }, out.after.status === "FAILED"
      ? "The change was detected. A verdict built on edited evidence would not be trusted."
      : "No check reported this change."));
}
