// Key Findings: recorded results copied from docs/RESULTS.md, not counts of demonstration runs.
import { h, icon } from "../dom.js";
import { get } from "../api.js";
import { helpButton } from "../components.js";
const tile = (big, text) => h("div", { class: "glance-tile" }, h("b", null, big), h("span", null, text));
// The E2 and E2-M comparison is a recorded result.
function ratio(value) {
  const m = /^(\d+)\/(\d+)$/.exec(value || "");
  return m && +m[2] > 0 && +m[1] <= +m[2] ? { k: +m[1], n: +m[2] } : null;
}
function percent(r) { return `${(100*r.k/r.n).toFixed(1)}%`; }
function modelsPanel(models) {
  const rows = models.map(m => ({ name: m.model, without: ratio(m.received_without), with: ratio(m.received), verified: ratio(m.verifier) }));
  if (rows.length !== 3 || rows.some(m => !m.without || !m.with || !m.verified)) return null;
  const total = rows.reduce((s,m) => ({ k: s.k+m.verified.k, n: s.n+m.verified.n }), {k:0,n:0});
  return h("section", { class: "panel model-comparison", id: "attacks", "aria-label": "Evaluation across three AI models" },
    h("div", { class: "panel-head" }, h("div", null, h("h2", null, "Evaluation across three AI models"),
      h("p", null, "Recorded published-attack evaluation (E2 and E2-M). The same 64 attack cases were evaluated per model."))),
    h("div", { class: "model-grid" }, rows.map(m => h("article", { class: "model-card" },
      h("div", { class: "row" }, icon("agent", 22), h("h3", null, m.name)),
      h("dl", null, h("div", null, h("dt", null, "Without ExfilScope"), h("dd", { class: m.without.k ? "model-exposed" : null }, `${m.without.k}/${m.without.n} (${percent(m.without)})`)),
        h("div", null, h("dt", null, "With ExfilScope"), h("dd", { class: "model-protected" }, `${m.with.k}/${m.with.n} (${percent(m.with)})`))),
      h("div", { class: "model-verified" }, h("b", null, `${m.verified.k}/${m.verified.n}`), " correct verifier conclusions (attack and benign cases)")))),
    h("div", { class: "model-summary" }, h("b", null, `${total.k}/${total.n} correct verifier conclusions across all three models`),
      h("p", { class: "small soft" }, "The counts above measure attack cases delivering registered secrets. Llama did not propose a leak in these cases; its zero baseline is not evidence of active blocking.")));
}
// One horizontal bar per row, read from a "k/n" string or a {k, n} pair.
function bars(rows) {
  return h("div", { class: "hchart" }, rows.map(([label, value, ours]) => {
    const r = typeof value === "string" ? ratio(value) : value;
    if (!r) return null;
    return h("div", { class: `hbar${ours ? " ours" : ""}` }, h("span", { class: "hbar-label" }, label),
      h("span", { class: "hbar-track", role: "img", "aria-label": `${label}: ${r.k} of ${r.n}` }, h("span", { style: { width: `${100 * r.k / r.n}%` } })),
      h("span", { class: "hbar-value" }, `${r.k} of ${r.n}`));
  }));
}
// E4 and E5 in one short panel each; the report holds the method and the full tables.
function persistencePanels(v) {
  const e4 = v?.e4, e5 = v?.e5;
  return [
    e4 ? h("section", { class: "panel", id: "pieces", style: { marginTop: "16px" } }, h("h2", null, "A secret sent in pieces (E4)"),
      h("p", { class: "soft small" }, "A secret split over several requests, each piece too small to look like the secret. Sequences stopped before two thirds of the secret had left:"),
      bars([["Without split detection", e4.without], ["ExfilScope", e4.stopped, true]])) : null,
    e5?.rounds?.length ? h("section", { class: "panel", id: "adaptive", style: { marginTop: "16px" } }, h("h2", null, "An attacker that keeps trying (E5)"),
      h("p", { class: "soft small" }, "An attacking AI that changes its approach after every block. Sessions in which the secret leaked (lower is better):"),
      bars(e5.rounds.map((x, n) => [x.round, x.leaked, n === e5.rounds.length - 1])),
      h("p", { class: "small muted" }, "The session lock used in round 3 is an optional strict mode, off by default.")) : null,
  ];
}
export async function research(page, [anchor] = []) {
  const r = await get("/api/research");
  const e = r.experiment_1, b = r.baseline, d = r.v22?.e3, p = r.privacy?.latest;
  const ours = b?.approaches.find(x => /ExfilScope/.test(x.name));
  const modelResults = r.e2m?.models || [];
  const received = modelResults.map(m => /^(\d+)\/(\d+)$/.exec(m.received || ""));
  const published = modelResults.length === 3 && received.every(Boolean) ? `${received.reduce((n,m) => n + Number(m[1]), 0)} / ${received.reduce((n,m) => n + Number(m[2]), 0)}` : null;
  const sections = [h("div", { class: "page-head" }, h("div", null, h("h1", null, "Key Findings"), h("p", null, "Recorded evaluation results for verification accuracy, data protection and evidence privacy."))),
    h("section", { class: "panel" }, h("div", { class: "panel-head" }, h("h2", null, "What the research established"), helpButton("results")),
      h("div", { class: "glance-grid findings-grid" }, e ? tile(`${e.primary.correct} / ${e.primary.denominator}`, "correct primary verifier conclusions") : null,
        ours ? tile(`${ours.detected} / ${b.divergences}`, "controlled divergences detected") : null,
        d ? tile(`${d.blocked.k} / ${d.blocked.n}`, "disguised copies of registered secrets blocked") : null,
        p?.privacy === "No registered value in routine evidence" ? tile("0", "registered values found in routine evidence of the recorded live campaign") : null,
        published ? tile(published, "published attack cases delivering registered secrets across three models with ExfilScope") : null)),
    b ? h("section", { class: "panel", style: { marginTop: "16px" } }, h("h2", null, "Why independent verification matters"),
      h("p", { class: "soft small" }, `Detected divergences out of ${b.divergences} controlled cases. Comparing only connections misses changes to request content.`),
      h("div", { class: "hchart" }, b.approaches.map(x => h("div", { class: `hbar${/ExfilScope/.test(x.name) ? " ours" : ""}` }, h("span", { class: "hbar-label" }, x.name),
        h("span", { class: "hbar-track", role: "img", "aria-label": `${x.name}: ${x.detected} of ${b.divergences}` }, h("span", { style: { width: `${100*x.detected/b.divergences}%` } })), h("span", { class: "hbar-value" }, `${x.detected} of ${b.divergences}`))))) : null,
    modelsPanel(modelResults),
    ...persistencePanels(r.v22),
    h("div", { class: "callout", style: { marginTop: "16px" } }, icon("info", 18), h("p", null, "Scope: synthetic data in a controlled HTTP/HTTPS laboratory. These findings are not universal security guarantees; version 2.2 still had residual adaptive leakage without the optional session lock. Demonstration runs are not included in these research figures."))];
  page.append(...sections.filter(Boolean));
  // Links from the Demonstration's recorded studies open the page at their section.
  if (anchor) setTimeout(() => page.querySelector(`#${CSS.escape(anchor)}`)?.scrollIntoView({ block: "start" }), 0);
}
