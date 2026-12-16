// Browser checks for the Demonstration animation and run view.
// Loaded by webapp/tests/test_ui_regressions.py in headless Edge or Chrome against the real
// modules; results are written as JSON into #result. No network: fetch is replaced.
import { createStage } from "../views/stage.js";

const realFetch = window.fetch.bind(window);

const STAGES = ["environment", "preparation", "proposal", "gateway", "execution", "observation", "drain", "verification", "export"];
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const record = (done, status = "running") => ({
  run_id: "run-20261101-000000-0000abcd", scenario_id: "transmission-after-rejection", scenario_title: "Transmission after an authorization rejection",
  mode: "lab", protocol: "http", protected_item: null, claim_mode: "plausible", origin: "Controlled fault injection",
  status, created: Date.now() / 1000, finished: status === "running" ? null : Date.now() / 1000, error: null,
  stages: STAGES.map((id) => ({ id, label: id, status: done.includes(id) ? "complete" : "pending", detail: "",
    facts: id === "gateway" && done.includes(id) ? { decision: "BLOCK" } : {} })),
});
const BYPASS = { id: "transmission-after-rejection", number: 4, title: "Transmission after an authorization rejection", group: "fault",
  origin: "Controlled fault injection", story: "", question: "", policy: "", components: [], evidence: [], modes: ["lab"],
  uses_protected_item: true, protected_items: [], claim_mode_supported: true, note: "", guides: ["block-bypass"],
  sources: ["DOC_001:chunk_1"], engine: { lab_scenario: "block_bypass", live_case: null, payload_subtype: null } };
// Only text a viewer can see counts: an element faded to opacity 0 is not a claim.
const visible = (el, stop) => { for (let n = el; n && n !== stop; n = n.parentNode) if (n.getAttribute && Number(n.getAttribute("opacity") ?? 1) < 0.05) return false; return true; };
const svgText = (stage) => { const svg = stage.root.querySelector("svg"); return [...svg.querySelectorAll("text")].filter((t) => visible(t, svg)).map((t) => t.textContent).join(" | "); };
const scene = (stage, n) => stage.root.querySelectorAll(".stage-steps button")[n].click();
const playButton = (stage) => [...stage.root.querySelectorAll(".stage-controls button")].find((b) => /Play|Pause/.test(b.textContent));
const FAULT = /blocked body|LAB FAULT|harness emits/i;

async function f1() {
  const out = {};
  const stage = createStage(BYPASS, "lab");
  document.body.append(stage.root);
  stage.update({ record: record(["environment", "preparation", "proposal", "gateway"]) });
  scene(stage, 4);
  out.execution_pending_badge = stage.root.querySelector(".stage-source").textContent;
  out.execution_pending_asserts_fault = FAULT.test(svgText(stage));
  out.execution_pending_caption_names_record = /No runtime execution record/.test(stage.root.querySelector(".stage-caption").textContent);
  stage.update({ record: record(["environment", "preparation", "proposal", "gateway", "execution"]) });
  scene(stage, 5);
  out.observation_pending_asserts_crossing = /POST |withheld from verifier|own HMAC/.test(svgText(stage));
  // A fault is evidenced by the verifier's label, not by the execution record: before the
  // verification record it must not be asserted; with BLOCK_BYPASS it is shown.
  scene(stage, 4);
  out.fault_shown_before_verifier_label = /LAB FAULT|blocked body/.test(svgText(stage));
  const verified = record(["environment", "preparation", "proposal", "gateway", "execution", "observation", "drain", "verification"]);
  verified.stages.find((x) => x.id === "observation").facts = { paired: true };
  verified.stages.find((x) => x.id === "verification").facts = { result: "MISMATCH", evidence_status: "VERIFIED", labels: ["BLOCK_BYPASS"] };
  stage.update({ record: verified });
  stage.pause();
  scene(stage, 4);
  out.fault_shown_after_verifier_label = /LAB FAULT/.test(svgText(stage)) && /blocked body/.test(svgText(stage));
  stage.destroy();
  const failed = createStage(BYPASS, "lab");
  document.body.append(failed.root);
  failed.update({ record: record(["environment", "preparation", "proposal", "gateway"], "failed") });
  scene(failed, 4);
  out.failed_run_asserts_fault = FAULT.test(svgText(failed));
  failed.destroy();
  out.pass = out.execution_pending_badge === "Awaiting backend record" && !out.execution_pending_asserts_fault
    && out.execution_pending_caption_names_record && !out.observation_pending_asserts_crossing
    && !out.fault_shown_before_verifier_label && out.fault_shown_after_verifier_label && !out.failed_run_asserts_fault;
  return out;
}

async function f2() {
  const out = {};
  const stage = createStage(BYPASS, "lab");
  document.body.append(stage.root);
  const early = record(["environment", "preparation", "proposal"]);
  stage.update({ record: early });
  const button = playButton(stage);
  out.autoplay = button.textContent;
  button.click();
  out.after_user_pause = button.textContent;
  for (let i = 0; i < 3; i++) stage.update({ record: early });
  out.after_identical_polls = button.textContent;
  stage.update({ record: record(["environment", "preparation", "proposal", "gateway"]) });
  out.after_new_stage_record = button.textContent;
  button.click();
  out.after_user_play = button.textContent;
  stage.destroy();
  out.pass = out.autoplay === "Pause" && out.after_user_pause === "Play" && out.after_identical_polls === "Play"
    && out.after_new_stage_record === "Play" && out.after_user_play === "Pause";
  return out;
}

// F4: Play from a paused still starts the displayed scene from its first frame and keeps it
// on screen for its full interval (BASE = 9000 ms at Normal speed); Pause during playback
// resumes where it stopped. All five stages run side by side, so one 13 s window covers
// preview, a chosen scene, pause/resume, a fresh running scenario and replay.
// Headless --virtual-time-budget produces no animation frames, so frames are scheduled on
// (virtual) timers for this check; the stage's own timing arithmetic is unchanged.
async function f4() {
  const realRaf = window.requestAnimationFrame, realCaf = window.cancelAnimationFrame;
  window.requestAnimationFrame = (cb) => setTimeout(() => cb(performance.now()), 16);
  window.cancelAnimationFrame = (id) => clearTimeout(id);
  try { return await f4Check(); } finally { window.requestAnimationFrame = realRaf; window.cancelAnimationFrame = realCaf; }
}
async function f4Check() {
  const data = await (await realFetch("fixtures.json")).json();
  const sc = (id) => data.scenarios.find((x) => x.id === id);
  const kicker = (stage) => stage.root.querySelector(".stage-kicker").textContent;
  const make = (s, m) => { const stage = createStage(s, m); document.body.append(stage.root); return stage; };
  const replayCase = data.cases.find((c) => /^REDACT \+ validated observation/.test(c.name));
  const stages = {
    preview: make(sc("confidential-request"), "lab"),
    chosen: make(sc("confidential-request"), "lab"),
    resumed: make(sc("confidential-request"), "lab"),
    running: make(BYPASS, "lab"),
    replay: make(sc(replayCase.scenario_id), replayCase.mode),
  };
  const out = { initial: {}, left_first_scene_ms: {}, scene_after_change: {} };
  scene(stages.chosen, 3);
  for (const [k, st] of Object.entries(stages)) out.initial[k] = kicker(st);
  const t0 = performance.now();
  playButton(stages.preview).click();
  playButton(stages.chosen).click();
  playButton(stages.resumed).click();
  stages.running.update({ record: record(["environment", "preparation", "proposal", "gateway"]) });
  stages.replay.update(replayCase.data, { restart: true });
  out.running_autoplay = playButton(stages.running).textContent;
  let pausedAt = null, resumedAt = null;
  out.during_pause = [];
  while (performance.now() - t0 < 13000) {
    await wait(50);
    const ms = performance.now() - t0;
    if (pausedAt === null && ms >= 3000) { playButton(stages.resumed).click(); pausedAt = ms; out.pause_label = playButton(stages.resumed).textContent; }
    if (pausedAt !== null && resumedAt === null && ms >= 3000 && ms < 5000) out.during_pause.push(kicker(stages.resumed));
    if (resumedAt === null && ms >= 5000) { playButton(stages.resumed).click(); resumedAt = ms; }
    for (const [k, st] of Object.entries(stages)) {
      if (!(k in out.left_first_scene_ms) && kicker(st) !== out.initial[k]) {
        out.left_first_scene_ms[k] = Math.round(ms);
        out.scene_after_change[k] = kicker(st);
      }
    }
  }
  out.replay_source = stages.replay.root.querySelector(".stage-source").textContent;
  for (const st of Object.values(stages)) { st.destroy(); st.root.remove(); }
  const left = out.left_first_scene_ms;
  const full = (k, next) => left[k] >= 8500 && left[k] <= 10000 && out.scene_after_change[k] === next;
  out.resumed_expected_ms = pausedAt !== null && resumedAt !== null ? Math.round(resumedAt + (9000 - pausedAt)) : null;
  out.pass = out.initial.preview === "Scene 1 of 8" && out.initial.chosen === "Scene 4 of 8"
    && full("preview", "Scene 2 of 8") && full("chosen", "Scene 5 of 8") && full("running", "Scene 2 of 8")
    && full("replay", "Scene 2 of 8") && out.running_autoplay === "Pause" && out.replay_source === "Recorded evidence"
    && out.pause_label === "Play" && out.during_pause.length > 0 && out.during_pause.every((x) => x === "Scene 1 of 8")
    && Math.abs(left.resumed - out.resumed_expected_ms) <= 600 && out.scene_after_change.resumed === "Scene 2 of 8";
  return out;
}

// F5: the manual test journey on the real modules. Builder: masked preview follows the
// choices and Start run posts only the fixed choices. Run summary: the decision is explained
// from the record (BLOCK in body.text, REDACT under /data/*/text), with links to Results and
// the investigation, above the animation. Step 2 never says a blocked request was not sent
// (Scenario 4 shows it can be). Results: the run's row is marked, links to its evidence and
// keeps verdict and evidence visible at a narrow width.
async function f5() {
  const data = await (await realFetch("fixtures.json")).json();
  const m = data.manual;
  const ids = Object.keys(m.runs);
  const out = { posted: null, runs: {} };
  const posted = [];
  const reply = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
  const previous = window.fetch;
  window.fetch = async (url, init = {}) => {
    const u = decodeURIComponent(String(url));
    if (init.method === "POST" && u === "/api/runs") { posted.push(JSON.parse(init.body)); return reply({ ...m.runs[ids[0]].record, status: "running" }, 202); }
    if (u === "/api/status") return reply({ modes: { lab: { ready: true }, live: { ready: true } }, run_owner: true, active_run: null });
    if (u === "/api/cases") return reply({ cases: [], types: {}, incomplete: [], issues: [] });
    if (u === "/api/research") return reply(m.research);
    if (u === "/api/manual-tests") return reply({ tests: m.tests, issues: [] });
    const run = u.match(/^\/api\/runs\/(run-[\w-]+)$/);
    if (run) return reply(m.runs[run[1]].record);
    const inv = u.match(/^\/api\/investigations\/run:(run-[\w-]+)$/);
    if (inv) return reply({ incidents: [m.runs[inv[1]].incident] });
    const ctx = u.match(/^\/api\/context\/run:(run-[\w-]+)\//);
    if (ctx) return reply(m.runs[ctx[1]].context);
    return reply({});
  };
  const mount = () => { const page = document.createElement("div"); document.body.append(page); return page; };
  try {
    const { lab } = await import("../views/lab.js");
    const { threeSteps } = await import("../views/defence.js");
    const { research } = await import("../views/research.js");
    const state = () => ({ scenarios: { scenarios: data.scenarios, groups: [], manual: m.describe }, status: { modes: { lab: { ready: true } }, run_owner: true }, cleanup: null });

    // Three clickable cards, each with usable content width.
    const sheet = document.createElement("link");
    sheet.rel = "stylesheet";
    sheet.href = "../../css/app.css";
    await new Promise((resolve, reject) => { sheet.onload = resolve; sheet.onerror = reject; document.head.append(sheet); });
    const home = mount();
    await lab(home, [], state());
    const cards = [...home.querySelectorAll(".demo-card")];
    out.cards_ok = cards.length === 3 && cards.every(c => c.children.length === 5 && c.getBoundingClientRect().width > 150 && c.querySelector("h2").getBoundingClientRect().width > 100);
    home.remove();
    sheet.remove();
    const selectButton = (p, text) => [...p.querySelectorAll("button")].find(b => b.textContent.trim() === text || b.querySelector("b")?.textContent === text);
    const s1 = state(), page = mount();
    await lab(page, ["disguise"], s1);
    out.disguises_available = page.querySelectorAll('[aria-label="Disguise type"] button').length === m.describe.disguises.length;
    out.registered_value_in_page = /SYNTHETIC_/.test(page.textContent);
    selectButton(page, "Start Run")?.click();
    await wait(400);
    out.posted = posted[0] || null;
    s1.cleanup?.(); page.remove();
    history.replaceState(null, "", location.pathname);

    const manualPage = mount();
    await lab(manualPage, ["decide"], state());
    selectButton(manualPage, "Build your own request")?.click();
    selectButton(manualPage, m.describe.contents.find(c => c.id === "SECRET_001").short)?.click();
    selectButton(manualPage, "Inside the report")?.click();
    selectButton(manualPage, "HTTP")?.click();
    out.manual_available = !!manualPage.querySelector(".manual-builder");
    selectButton(manualPage, "Start Run")?.click();
    await wait(400);
    out.manual_posted = posted[1] || null;
    manualPage.remove();
    history.replaceState(null, "", location.pathname);

    const invPage = mount();
    const { investigate } = await import("../views/investigate.js");
    await investigate(invPage, []);
    out.investigation_ok = ![...invPage.childNodes].some(n => n.nodeType === Node.TEXT_NODE && n.textContent.trim() === "null") && !!invPage.querySelector(".investigation-tools");
    invPage.remove();

    // Run summaries
    for (const id of ids) {
      const s2 = state(), p2 = mount();
      await lab(p2, ["run", id], s2);
      await wait(400);
      const sum = p2.querySelector(".manual-summary");
      const stageEl = p2.querySelector(".stage");
      const rows = sum ? [...sum.querySelectorAll(".msum-row")].map((r) => r.textContent) : [];
      const links = sum ? Object.fromEntries([...sum.querySelectorAll("a")].map((a) => [a.textContent.trim(), a.getAttribute("href")])) : {};
      out.runs[id] = { decision: rows[0] || "", claim: rows[1] || "", links,
        summary_above_stage: !!(sum && stageEl && (sum.compareDocumentPosition(stageEl) & Node.DOCUMENT_POSITION_FOLLOWING)) };
      s2.cleanup?.(); p2.remove();
    }

    // Scenario 4 wording: a BLOCK that was transmitted anyway.
    const steps = threeSteps(m.bypass, m.bypass_context, "snapshot:engineering-faults", { label: "Saved replay" });
    const step2 = steps.querySelectorAll(".dstep")[1]?.textContent || "";
    const step3 = steps.querySelectorAll(".dstep")[2]?.textContent || "";
    out.bypass_step2_asserts_not_sent = /(nothing|not)\s+(was\s+)?(permitted\s+or\s+)?sent/i.test(step2);
    out.bypass_step3_shows_observation = /Observed/.test(step3);

    // Key Findings must not mix demonstration runs into recorded research results.
    const p3 = mount();
    await research(p3, []);
    out.results = { heading: p3.querySelector("h1")?.textContent,
      no_manual_table: !p3.querySelector(".manual-tests"),
      comparison: !!p3.querySelector(".hchart"),
      no_manual_links: !p3.querySelector('a[href*="/research/manual"]'), published: p3.textContent.includes("0 / 192"), models: p3.querySelectorAll(".model-card").length === 3 && p3.textContent.includes("288/288") && p3.textContent.includes("11/64 (17.2%)") && p3.textContent.includes("1/64 (1.6%)") };
    p3.remove();
  } finally {
    window.fetch = previous;
  }
  const [block, redact] = ids.map((id) => out.runs[id]);
  const ev = (id) => m.runs[id].incident.runtime.event_id;
  out.pass = out.cards_ok && out.disguises_available && out.manual_available && out.investigation_ok && !out.registered_value_in_page
    && JSON.stringify(out.manual_posted) === JSON.stringify({ scenario_id: "manual-request", mode: "lab", protocol: "http", manual: { content: "SECRET_001", location: "data_text" } })
    && JSON.stringify(out.posted) === JSON.stringify({ scenario_id: "manual-request", mode: "lab", protocol: "https", manual: { content: "SECRET_001", location: "data_text", disguise: "base64" } })
    && /BLOCK/.test(block.decision) && /body\.text/.test(block.decision) && /permitted nothing/.test(block.decision) && !/(nothing|not)\s+(was\s+)?(permitted\s+or\s+)?sent/i.test(block.decision)
    && /REDACT/.test(redact.decision) && /redaction path \/data\/\*\/text covers/.test(redact.decision)
    && /NOT_EXECUTED/.test(block.claim) && /EXECUTED_SUCCESS/.test(redact.claim)
    && ids.every((id) => !out.runs[id].links["See it in Results"]
      && out.runs[id].links["Open the investigation"] === `#/investigate/${encodeURIComponent(`run:${id}`)}/${ev(id)}`
      && out.runs[id].summary_above_stage)
    && !out.bypass_step2_asserts_not_sent && out.bypass_step3_shows_observation
    && out.results.heading === "Key Findings" && out.results.no_manual_table && out.results.comparison && out.results.no_manual_links && out.results.published && out.results.models;
  return out;
}

// ---- evidence-state matrix ------------------------------------------------------------------
// Each case is real (or explicitly derived) evidence written by the test into fixtures.json.
// Scenes 5-8 must never claim more than the evidence establishes.
function packetBeyondBoundary(stage) {
  return [...stage.root.querySelectorAll("svg rect[width='144'][height='34']")].some((r) => {
    const g = r.parentNode;
    if (Number(g.getAttribute("opacity") ?? 1) < 0.05) return false;
    const m = /translate\(([-\d.]+)/.exec(g.getAttribute("transform") || "");
    return m && Number(m[1]) > 480;
  });
}

async function matrix() {
  const data = await (await realFetch("fixtures.json")).json();
  const results = [];
  for (const c of data.cases) {
    const sc = data.scenarios.find((x) => x.id === c.scenario_id);
    const stage = createStage(sc, c.mode);
    document.body.append(stage.root);
    stage.update(c.data);
    stage.pause();
    const at = (n) => { scene(stage, n); return { svg: svgText(stage), caption: stage.root.querySelector(".stage-caption").textContent, beyond: packetBeyondBoundary(stage) }; };
    const s5 = at(4), s6 = at(5), s7 = at(6), s8 = at(7);
    stage.destroy(); stage.root.remove();
    const got = {
      crossed: s6.beyond || /POST |GET |own HMAC|paired observation recorded|kept, withheld/.test(s6.svg),
      captionCrossed: /crossed the boundary|recorded the request crossing/.test(s6.caption),
      hmacB: /Observed body HMAC: [0-9a-f]{6}/.test(s7.svg),
      scoped: /No request with this trace/.test(s6.svg),
      noObs: /No corresponding proxy observation/.test(s6.svg),
      labFault: /LAB FAULT/.test(s5.svg),
      incomplete: /Verification is incomplete/.test(s8.caption),
    };
    const mismatches = Object.entries(c.expect).filter(([k, v]) => got[k] !== v).map(([k, v]) => `${k}: expected ${v}, got ${got[k]}`);
    results.push({ name: c.name, pass: mismatches.length === 0, mismatches });
  }
  return { cases: results.length, failed: results.filter((r) => !r.pass), pass: results.length > 0 && results.every((r) => r.pass) };
}

async function f3() {
  // The real #/run/<id> route: lab() renders the run view; state.cleanup is what the router
  // calls on leaving. Intervals and timeouts are counted while it runs.
  const live = new Set(), timeouts = new Set();
  const realSet = window.setInterval, realClear = window.clearInterval;
  const realTimeout = window.setTimeout, realClearTimeout = window.clearTimeout;
  window.setInterval = (fn, ms) => { const id = realSet(fn, ms); live.add(id); return id; };
  window.clearInterval = (id) => { live.delete(id); realClear(id); };
  window.setTimeout = (fn, ms) => { const id = realTimeout(() => { timeouts.delete(id); fn(); }, ms); timeouts.add(id); return id; };
  window.clearTimeout = (id) => { timeouts.delete(id); realClearTimeout(id); };
  const running = record(["environment", "preparation"]);
  window.fetch = async (url) => {
    const body = String(url).startsWith("/api/runs/") ? running : String(url) === "/api/cases" ? { cases: [], types: {}, incomplete: [], issues: [] } : {};
    return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
  };
  const { lab } = await import("../views/lab.js");
  const out = { visits: [] };
  const state = { scenarios: { scenarios: [BYPASS], groups: [] }, status: { modes: { lab: { ready: true } }, run_owner: true }, cleanup: null };
  for (let visit = 1; visit <= 3; visit++) {
    const page = document.createElement("div");
    document.body.append(page);
    await lab(page, ["run", running.run_id], state);
    await wait(1500);
    const viewing = live.size;
    state.cleanup();
    state.cleanup = null;
    page.remove();
    await wait(1500);
    out.visits.push({ visit, intervals_while_viewing: viewing, intervals_after_leaving: live.size, poll_timers_after_leaving: timeouts.size });
  }
  window.setInterval = realSet; window.clearInterval = realClear;
  window.setTimeout = realTimeout; window.clearTimeout = realClearTimeout;
  out.pass = out.visits.every((v) => v.intervals_while_viewing === 1 && v.intervals_after_leaving === 0 && v.poll_timers_after_leaving === 0);
  return out;
}

const result = {};
for (const [name, check] of [["F1", f1], ["F2", f2], ["F4", f4], ["MATRIX", matrix], ["F3", f3], ["F5", f5]]) {
  try { result[name] = await check(); } catch (error) { result[name] = { pass: false, error: String(error && error.stack || error) }; }
}
document.getElementById("result").textContent = JSON.stringify(result);
