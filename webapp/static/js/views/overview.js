// Overview: the problem, the idea and the clickable system diagram.
import { h, icon, fill } from "../dom.js";
import { architecture, componentDetail, helpButton } from "../components.js";

const STEPS = [
  ["The problem", "AI agents can read company documents and send requests. Confidential information may be included, and the agent's own report cannot prove what reached the network."],
  ["Our solution", "A gateway allows safe requests, removes protected values where policy permits, or blocks the request. An independent proxy records observed traffic separately."],
  ["Our contribution", "The verifier compares the permitted request and the independent observation using two privacy-minimized ledgers. It reports MATCH for supported agreement, MISMATCH for supported divergence, or UNVERIFIED when evidence is insufficient."],
];
// Plain list of the diagram for narrow screens, where the drawing would be too small to read.
const PATH = ["Fake documents", "AI agent", "Security gateway", "Sender", "Monitor", "Receiving server"];

export async function overview(page) {
  let selected = "gateway";
  const diagramHost = h("div", { class: "arch-wide" });
  const detailHost = h("div", { class: "sunken", style: { marginTop: "16px" }, "aria-live": "polite" });
  const draw = (focus = false) => {
    fill(diagramHost, architecture((id) => { selected = id; draw(true); }, selected));
    fill(detailHost, componentDetail(selected));
    if (focus) diagramHost.querySelector('[aria-pressed="true"]')?.focus();
  };
  draw();


  page.append(
    h("section", { class: "hero hero-single" },
      h("div", null,
        h("h1", null, "Protect AI requests. Verify what actually happened."),
        h("p", { class: "lede" }, "ExfilScope helps prevent confidential data from being sent by AI agents and independently checks what reached the monitored network boundary, without retaining registered secrets in routine evidence."),
        h("div", { class: "row" },
          h("a", { class: "btn primary", href: "#/lab" }, icon("flask", 16), "Start demonstration")))),
    h("ol", { class: "how-steps" }, STEPS.map(([title, text], n) => h("li", { class: "panel" },
      h("span", { class: "exp-n", "aria-hidden": "true" }, String(n + 1)), h("h2", null, title), h("p", null, text)))),
    h("section", { class: "panel", id: "architecture" },
      h("div", { class: "panel-head" }, h("div", null, h("h2", null, "The whole system"), h("p", null, "Click any box to see what it does. The laboratory uses synthetic documents and local receivers.")), helpButton("architecture")),
      diagramHost,
      h("ol", { class: "arch-narrow" }, PATH.map((x) => h("li", null, x))),
      h("p", { class: "arch-narrow small soft" }, "The gateway writes Ledger A, the monitor writes Ledger B, and the verifier compares the two logs."),
      detailHost));
}

