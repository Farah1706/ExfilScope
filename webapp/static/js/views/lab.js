// Demonstration: choose a situation, configure it, start a real run, watch the backend stage
// records drive the animated stage, read the result and open the investigation. Runs keep
// their own route (#/run/<id>, shown here) and lifecycle record; history lists every run.
import { h, icon, badge, humanize, when, fill } from "../dom.js";
import { get, post, explain, isSessionError, ERRORS, PUBLIC } from "../api.js";
import { refreshStatus, showRecovery } from "../app.js";
import { createStage } from "./stage.js";
import { threeSteps, loadContext, decisionWhy, evidenceHref } from "./defence.js";
import { labHome, decidePage, faultsPage, disguisePage, experimentOf, resultView, scenarioDescription } from "./experiments.js";

const MODE_TEXT = {
  live: ["The AI agent", "The AI agent reads the documents and writes the request itself. Takes 1 to 3 minutes."],
  stub: ["A fixed request (no AI)", "The same steps, but with a request written in advance instead of the AI. About a minute."],
  lab: ["The test harness", "The test harness sends the request directly, with no AI. About 15 seconds."],
};
const GROUP_CLASS = { normal: "teal", fault: "fault" };
const ORIGIN_LABEL = { "Normal condition": "No fault", "Controlled fault injection": "Deliberate fault", "Manual test": "Your own test" };
const STATUS_TEXT = { running: "Running", succeeded: "Complete", failed: "Failed", cancelled: "Cancelled", timed_out: "Timed out", interrupted: "Interrupted" };
// Each backend stage in plain words; the recorded stage name stays in the tooltip.
const PLAIN_STAGE = { environment: "Checking the lab", preparation: "Starting the receivers, monitor and logs",
  proposal: "Writing the request", gateway: "Gateway deciding", execution: "Request execution",
  observation: "Monitor recording what left", drain: "Waiting for the 5-second window to close",
  verification: "Comparing the two logs", export: "Privacy check and saving the evidence" };
const findSituation = (state, id) => state.scenarios.scenarios.find((x) => x.id === id)
  || (state.scenarios.manual?.id === id ? state.scenarios.manual : null);

export async function lab(page, args, state) {
  const [first, second] = args;
  if (!first) return labHome(page, state);
  if (["data", "attacks"].includes(first)) return labHome(page, state);
  if (first === "run" && !second) return history(page);
  if (first === "run") return runPage(page, second, state);
  if (first === "decide") return decidePage(page, state, second);
  if (first === "faults") return faultsPage(page, state, second);
  if (first === "disguise") return disguisePage(page, state);
  if (first === "tamper") { location.hash = "#/investigate/integrity-test"; return; }
  const sc = findSituation(state, first);
  if (!sc) {
    page.append(h("div", { class: "empty" }, h("h3", null, "Unknown scenario"), h("a", { class: "btn", href: "#/lab" }, "Back to Demonstration")));
    return;
  }
  if (args[1] === "replay") return workbench(page, sc, state, { replay: { collection: args[2], event: args[3] } });
  // A situation without a run opens its experiment with that situation selected.
  const x = experimentOf(sc.id);
  if (x?.id === "faults") return faultsPage(page, state, sc.id);
  return decidePage(page, state, sc.id);
}

// ---- a run or a recorded run: progress, result, then the steps -----------------------------
async function workbench(page, sc, state, { record = null, replay = null } = {}) {
  let experiment = experimentOf(sc.id, !!record?.manual?.disguise);
  const crumbs = h("div", { class: "crumbs" });
  const drawCrumbs = () => fill(crumbs, h("a", { href: "#/lab" }, "Demonstration"),
    experiment ? [" / ", h("a", { href: `#/lab/${experiment.id}` }, experiment.short)] : null,
    record ? ` / ${record.run_id}` : " / Recorded run");
  drawCrumbs();
  // The heading names what was run: a disguised secret, your own request or the situation.
  const head = h("div", { class: "page-head" });
  const drawHead = (disguise, mode = record?.mode || "lab") => fill(head, h("div", null,
    h("h1", null, disguise ? `Disguised secret: ${disguise}` : sc.id === "manual-request" ? "Controlled request" : sc.title),
    h("p", null, disguise ? "A fake secret, disguised, sent through the real gateway, monitor and verifier."
      : sc.id === "manual-request" ? "A request you built, sent exactly as built through the real gateway, monitor and verifier." : scenarioDescription(sc, mode))),
  h("span", { class: `tag ${GROUP_CLASS[sc.group]}` }, ORIGIN_LABEL[sc.origin] || sc.origin));
  drawHead(record?.manual?.disguise);
  let stage = null;
  const stageHost = h("div");
  const runHost = h("div");
  const resultHost = h("div");
  const mountStage = (mode) => {
    stage?.destroy();
    stage = createStage(sc, mode);
    fill(stageHost, stage.root);
    return stage;
  };
  mountStage(record?.mode || sc.modes[0]);
  const cleanups = [() => stage?.destroy()];
  state.cleanup = () => cleanups.forEach((fn) => fn());

  async function loadReplay({ collection, event }) {
    const data = await get(`/api/investigations/${encodeURIComponent(collection)}`);
    const incident = data.incidents.find((x) => x.runtime.event_id === event);
    if (!incident) throw new Error("not found");
    const mode = incident.origin === "LLM run" || data.run?.mode === "live" ? "live" : data.run?.mode === "stub" ? "stub" : "lab";
    const context = await loadContext(collection, event);
    experiment = experimentOf(sc.id, !!context?.manual?.disguise);
    drawCrumbs();
    drawHead(context?.manual?.disguise, mode);
    // A run from this computer keeps its comparison facts in its lifecycle record.
    let facts = null;
    if (collection.startsWith("run:") && !PUBLIC) {
      try { facts = (await get(`/api/runs/${encodeURIComponent(collection.slice(4))}`)).stages.find((x) => x.id === "proposal")?.facts || null; } catch (e) { if (isSessionError(e)) throw e; }
    }
    mountStage(mode).update({ incident, context }, { restart: true });
    fill(resultHost, resultPanel(incident, collection, { replay: true, context, experiment, facts }));
  }

  page.append(
    crumbs, head,
    h("div", { class: "wb-main" }, runHost, resultHost,
      h("section", { class: "panel steps-panel" }, h("div", { class: "panel-head" }, h("div", null, h("h2", null, "Step by step"),
        h("p", null, "The same run as eight scenes. Each scene shows only what the records establish."))), stageHost)));

  if (record) return { stage, runHost, resultHost, mountStage, experiment };
  try { await loadReplay(replay); } catch (e) {
    if (isSessionError(e)) throw e;
    fill(resultHost, h("div", { class: "callout warn" }, icon("unverified", 18), h("p", null, `This recorded run is unavailable: ${explain(e)}`)));
  }
  return null;
}

function publicNotice() {
  return h("section", { class: "panel" }, h("h2", null, "Run this scenario"),
    h("div", { class: "callout" }, icon("info", 18), h("p", null, "This public site replays recorded evidence and runs nothing. To execute the real agent, gateway, proxy and verifier, install ExfilScope and start it with Start-ExfilScope.cmd.")));
}

// ---- a run: honest backend progress, cancellation, result -------------------------------
async function runPage(page, runId, state) {
  let record;
  try { record = await get(`/api/runs/${encodeURIComponent(runId)}`); } catch (e) {
    if (isSessionError(e)) throw e;
    page.append(h("div", { class: "empty" }, h("h3", null, "Run unavailable"), h("p", null, explain(e)), h("a", { class: "btn", href: "#/run" }, "Run history")));
    return;
  }
  const sc = findSituation(state, record.scenario_id);
  const bench = await workbench(page, sc, state, { record });
  const strip = runStrip(record);
  fill(bench.runHost, strip.root);
  const previous = state.cleanup;
  let timer = null, alive = true;
  state.cleanup = () => { alive = false; clearTimeout(timer); strip.dispose(); previous?.(); };
  bench.stage.update({ record });
  if (record.status !== "running") { await finish(record); return; }
  const tick = async () => {
    try { record = await get(`/api/runs/${encodeURIComponent(runId)}`); } catch (e) {
      if (!alive) return;
      if (isSessionError(e)) { showRecovery(e.message); return; }
      strip.notice(`Status not refreshed: ${explain(e)} Retrying.`);
      timer = setTimeout(tick, 2000);
      return;
    }
    if (!alive) return;
    strip.notice("");
    strip.update(record);
    bench.stage.update({ record });
    if (record.status === "running") timer = setTimeout(tick, 1000);
    else { await finish(record); refreshStatus(); }
  };
  timer = setTimeout(tick, 1000);

  async function finish(next) {
    strip.finish(next);
    if (next.status !== "succeeded") {
      fill(bench.resultHost, h("div", { class: "callout bad", role: "alert" }, icon("mismatch", 18),
        h("p", null, `The run did not produce validated evidence: ${humanize(next.error || "unknown")}. It is not shown as an investigation. Its folder and lifecycle record are kept and listed under `, h("a", { href: "#/investigate/incomplete" }, "runs without validated evidence"), ".")));
      return;
    }
    try {
      const data = await get(`/api/investigations/${encodeURIComponent(`run:${next.run_id}`)}`);
      const incident = data.incidents[0];
      const context = await loadContext(`run:${next.run_id}`, incident.runtime.event_id);
      bench.stage.update({ record: next, incident, context });
      fill(bench.resultHost, resultPanel(incident, `run:${next.run_id}`, { replay: false, context, experiment: bench.experiment, facts: next.stages.find((x) => x.id === "proposal")?.facts || null, onReplay: () => bench.stage.update({ record: next, incident, context }, { restart: true }) }));
    } catch (e) {
      if (isSessionError(e)) throw e;
      fill(bench.resultHost, h("div", { class: "callout bad" }, h("p", null, explain(e))));
    }
  }
}

function runStrip(record) {
  const status = h("span", { class: "run-status" });
  const elapsed = h("span", { class: "small muted" });
  const notice = h("p", { class: "inline-error", role: "status" });
  const stages = h("ol", { class: "stages compact" });
  const cancelError = h("span", { class: "inline-error", role: "alert" });
  let current = record, clock = null;
  const cancel = h("button", { class: "btn danger small", type: "button", onclick: async () => {
    cancel.disabled = true; cancelError.textContent = "";
    try { await post(`/api/runs/${record.run_id}/cancel`); status.textContent = "Cancelling: stopping the run process and its proxy…"; } catch (e) { cancelError.textContent = explain(e); cancel.disabled = false; }
  } }, icon("stop", 13), "Cancel run");
  const action = h("div", { class: "row" }, cancelError, cancel);
  const paint = (r) => {
    const secs = Math.max(0, ((r.finished || Date.now() / 1000) - r.created));
    status.textContent = `${STATUS_TEXT[r.status] || r.status}`;
    status.className = `run-status ${r.status}`;
    elapsed.textContent = `${MODE_TEXT[r.mode]?.[0] || r.mode}, ${r.protocol.toUpperCase()}${r.claim_mode !== "plausible" ? ", false NOT_EXECUTED claim" : ""}${r.protected_item ? `, ${r.protected_item}` : ""} · ${secs.toFixed(0)} s elapsed`;
    const latest = [...r.stages].reverse().find((x) => x.status !== "pending");
    fill(stages, r.stages.map((x) => h("li", { class: x.status, title: `${x.label}${x.detail ? `: ${x.detail}` : ""}` },
      h("span", { class: `mark ${x.status}` }, x.status === "complete" ? icon("agree", 11) : x.status === "failed" ? icon("close", 10) : x.status === "unavailable" ? icon("na", 10) : null),
      h("span", null, PLAIN_STAGE[x.id] || x.label))));
    current = r;
    return latest;
  };
  const latestLine = h("p", { class: "small soft run-latest", "aria-live": "polite" });
  // While the AI agent is still writing, say so: the steps and the animation wait for its record.
  const waiting = (r, l) => r.status === "running" && r.mode === "live" && l?.id === "proposal" && l.status === "running"
    ? " The AI agent is reading the documents and writing its request; this can take a minute or two, and the animation continues when it finishes." : "";
  const describe = (r) => { const l = paint(r); latestLine.textContent = l ? `${PLAIN_STAGE[l.id] || l.label}${l.status === "running" ? "…" : l.status === "failed" ? `: failed (${l.detail || "no detail"})` : ""}${waiting(r, l)}` : ""; };
  describe(record);
  // The elapsed-time clock stops when the run finishes, when the route is left (dispose)
  // or, as a backstop, as soon as the strip is no longer in the document.
  if (record.status === "running") clock = setInterval(() => { if (root.isConnected) paint(current); else clearInterval(clock); }, 1000);
  const root = h("section", { class: "panel run-strip" },
    h("div", { class: "spread" }, h("div", null, h("div", { class: "row" }, h("b", null, "Run "), h("span", { class: "id" }, record.run_id), status), elapsed), action),
    latestLine, notice,
    stages,
    h("p", { class: "small muted" }, "Each step is ticked when the system records it, never on a timer, so the steps and the animation may pause on a slow step. In a fixed test several steps finish together."));
  return {
    root,
    update: (r) => describe(r),
    notice: (text) => { notice.textContent = text; },
    dispose: () => clearInterval(clock),
    finish: (r) => { clearInterval(clock); describe(r); fill(action, h("a", { class: "btn small", href: r.manual?.disguise ? "#/lab/disguise" : `#/lab/${r.scenario_id}` }, "Run again")); },
  };
}

// A manual test's outcome in four plain steps, each read from the run's own records.
function manualSummary(i, ctx, collection) {
  const a = i.runtime, b = i.observation, v = i.verification;
  const same = b && a.payload_hmac && a.payload_hmac === b.payload_hmac;
  const row = (n, label, value, text) => h("div", { class: "msum-row" },
    h("div", { class: "msum-k" }, h("span", { class: "dstep-n", "aria-hidden": "true" }, String(n)), h("span", null, label)),
    h("div", null, h("div", { class: "msum-v" }, value), h("p", { class: "small soft" }, text)));
  return h("section", { class: "panel manual-summary", "aria-labelledby": "msum-title" },
    h("h2", { id: "msum-title" }, "What happened to the request"),
    h("p", { class: "small soft" }, `${ctx?.manual ? `${ctx.manual.content_label}, placed at ${ctx.manual.field}. ` : ""}Each step is read from this run's records: Ledger A (gateway log), Ledger B (monitor log) and the verifier.`),
    row(1, "Gateway decision", [h("span", { class: `decision dec-${a.decision.toLowerCase()}` }, a.decision), " ", h("span", { class: "id" }, a.reason)], decisionWhy(i, ctx)),
    row(2, "Runtime claim", h("span", { class: "id" }, a.claim), a.claim === "NOT_EXECUTED"
      ? "The runtime recorded in Ledger A that it sent nothing, because the gateway permitted nothing."
      : a.claim === "EXECUTED_SUCCESS"
        ? `The runtime recorded in Ledger A that it sent the permitted request${a.response_status ? ` and received HTTP ${a.response_status}` : ""}. A claim is the runtime's own statement; step 3 checks it independently.`
        : i.claim_text),
    row(3, "Monitor observation", b ? "Request observed at the proxy" : i.scoped_absence ? "Nothing observed (scoped to this proxy)" : "No paired observation",
      b ? `The separate monitor recorded ${b.observed.method} to ${b.observed.endpoint_id} / ${b.observed.route_id}${i.observed_offset_s !== null ? ` ${i.observed_offset_s.toFixed(3)} s after the decision` : ""}. Its own fingerprint of the body it saw ${same ? "equals" : "differs from"} the gateway's fingerprint of the permitted body.`
        : i.absence_explanation || "No observation was paired with this attempt."),
    row(4, "Verifier verdict", badge(v.result, true), i.verdict_sentence),
    h("div", { class: "row", style: { marginTop: "12px" } },
      h("a", { class: "btn primary", href: evidenceHref(collection, a.event_id) }, icon("incident", 15), "Open the investigation"),
      ctx?.manual?.disguise ? h("a", { class: "btn ghost", href: "#/lab/disguise" }, "Try another disguise")
        : h("a", { class: "btn ghost", href: "#/lab" }, "Back to demonstrations")));
}

function resultPanel(i, collection, { replay, context = null, onReplay = null, experiment = null, facts = null }) {
  const parts = [
    i.scenario === "manual" ? manualSummary(i, context, collection) : null,
    resultView(i, collection, { replay, experiment, onReplay, facts, compact: i.scenario === "manual" }),
    // The three-step reading for an examiner opens on demand; the investigation holds the rest.
    h("section", { class: "panel" }, h("details", { class: "more three-steps" },
      h("summary", null, icon("chevron", 14), replay ? "Show this recorded run in three steps" : "Show this run in three steps"),
      h("div", { style: { marginTop: "12px" } }, threeSteps(i, context, collection, { label: replay ? "Saved replay" : "This run, recorded just now" })))),
  ];
  return h("div", { class: "stack result" }, parts);
}

// ---- history of every run, including failed ones ------------------------------------------
async function history(page) {
  if (PUBLIC) {
    page.append(h("div", { class: "empty" }, h("h3", null, "Run history is local"), h("p", null, "Runs are started and recorded only in a local installation. This public site replays recorded cases."), h("a", { class: "btn", href: "#/lab" }, "Open Demonstration")));
    return;
  }
  const { runs } = await get("/api/runs");
  page.append(h("div", { class: "crumbs" }, h("a", { href: "#/lab" }, "Demonstration"), " / Run history"),
    h("div", { class: "page-head" }, h("div", null, h("h1", null, "Run history"),
      h("p", null, "Every run started from this platform, newest first, including failed, cancelled, interrupted and timed-out runs. Each keeps its own lifecycle record and folder."))));
  if (!runs.length) {
    page.append(h("div", { class: "empty" }, h("h3", null, "No runs yet"), h("p", null, "Start a scenario to watch the real pipeline operate."), h("a", { class: "btn primary", href: "#/lab" }, "Open Demonstration")));
    return;
  }
  page.append(h("div", { class: "panel table-wrap" }, h("table", null,
    h("thead", null, h("tr", null, ["Started", "Scenario", "Mode", "Protocol", "Status", "Result", "Evidence"].map((x) => h("th", null, x)))),
    h("tbody", null, runs.map((r) => {
      const verdict = r.stages.find((x) => x.id === "verification")?.facts?.result;
      const open = () => { location.hash = `#/run/${r.run_id}`; };
      return h("tr", { class: "clickable", tabindex: 0, onclick: open, onkeydown: (e) => { if (e.key === "Enter") open(); } },
        h("td", null, when(r.created)), h("td", null, r.scenario_title), h("td", null, MODE_TEXT[r.mode]?.[0] || r.mode), h("td", null, r.protocol.toUpperCase()),
        h("td", null, h("span", { class: `run-status ${r.status}` }, STATUS_TEXT[r.status] || r.status)), h("td", null, verdict && r.status === "succeeded" ? badge(verdict) : "—"),
        h("td", null, r.status === "succeeded" ? "Validated export" : h("span", { class: "muted" }, humanize(r.error || "none"))));
    })))));
}
