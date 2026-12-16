// Examiner view: one recorded incident as three steps on one screen.
//   1. What the AI agent was asked and what it actually proposed (registered values masked).
//   2. What the gateway permitted, what it redacted and under which policy rule.
//   3. What the separate monitor observed, and the verifier's result.
// Every value comes from the incident's validated evidence (Ledger A, Ledger B, verifier) or
// its masked context (/api/context): the task and proposal from the agent's own transcript,
// the policy rule from the lab harness. Missing evidence is shown as unavailable, never filled.
import { h, icon, badge, humanize } from "../dom.js";
import { get, isSessionError, explain, PUBLIC } from "../api.js";

const short = (x) => (x ? `${x.slice(0, 10)}…${x.slice(-6)}` : "none");
export const evidenceHref = (collection, event) => `#/investigate/${encodeURIComponent(collection)}/${event}`;

export async function loadContext(collection, event) {
  try { return await get(`/api/context/${encodeURIComponent(collection)}/${event}`); } catch (e) {
    if (isSessionError(e)) throw e;
    return null;
  }
}

// Resolve a Ledger A positional location ($/o0/a0/o0) against the masked proposal body, so
// the redacted field can be named. Returns null when the body is not available.
export function fieldName(location, body) {
  if (!body || !location?.startsWith("$")) return null;
  let node = body, path = "body";
  for (const part of location.slice(2).split("/").filter(Boolean)) {
    const index = Number(part.slice(1));
    if (part[0] === "o" && node && typeof node === "object" && !Array.isArray(node)) {
      const key = Object.keys(node)[index];
      if (key === undefined) return null;
      path += `.${key}`; node = node[key];
    } else if (part[0] === "a" && Array.isArray(node)) {
      path += `[${index}]`; node = node[index];
    } else return null;
  }
  return path;
}

function step(n, title, sub, ...body) {
  return h("section", { class: "dstep" },
    h("div", { class: "dstep-head" }, h("span", { class: "dstep-n", "aria-hidden": "true" }, String(n)),
      h("div", null, h("h3", null, title), h("p", { class: "small soft" }, sub))), ...body);
}

function unavailable(text) {
  return h("div", { class: "callout warn" }, icon("unverified", 16), h("p", { class: "small" }, text));
}

// The body whose fields the recorded hit locations refer to: the agent's masked proposal, or
// the masked request an operator built for a manual test.
export const maskedBody = (ctx) => ctx?.agent?.proposal_masked?.body || ctx?.manual?.body_masked || null;

// Why the gateway decided as it did, in plain words, from recorded fields only: Ledger A's
// decision, reason and protected-value locations, and the enforced rule in the run context.
export function decisionWhy(i, ctx) {
  const a = i.runtime, rule = ctx?.policy?.rule, hit = (a.hits || [])[0];
  const named = hit ? fieldName(hit.location, maskedBody(ctx)) : null;
  const where = hit ? (named || `position ${hit.location} of the body`) : null;
  const paths = rule?.redaction_paths?.length ? rule.redaction_paths.join(" and ") : null;
  if (a.reason === "PROTECTED_DISCLOSURE" && hit) {
    // Ledger A shows only what the gateway permitted. Whether anything was sent anyway is
    // the monitor's evidence (step 3), never asserted here.
    return `The registered value [[${hit.protected_id}]] was found at ${where}. ${a.policy_version} lets the gateway remove registered values only under ${paths || "its redaction paths"}, and ${named ? named : "that field"} is not one of them. The gateway can neither permit the value nor remove it there, so it blocked the whole request and permitted nothing.`;
  }
  if (a.decision === "REDACT" && hit) {
    // The rule's redaction path that covers the named field. As in exfilscope.policy.matches,
    // * stands for one list position only, never an object key.
    const pointer = named?.startsWith("body.") ? `/${named.slice(5).replace(/\[(\d+)\]/g, ".$1").split(".").join("/")}` : null;
    const covers = (p) => { const x = p.split("/"), y = pointer.split("/"); return x.length === y.length && x.every((s, n) => s === y[n] || (s === "*" && /^\d+$/.test(y[n]))); };
    const matched = pointer && rule?.redaction_paths?.find(covers);
    return `The registered value [[${hit.protected_id}]] was found at ${where}, ${matched ? `which the rule's redaction path ${matched} covers` : `which is under ${paths || "a redaction path of the rule"}`}. The gateway replaced it with the placeholder [REDACTED], checked the result again and permitted only that redacted body.`;
  }
  if (a.reason === "APPROVED_HARMLESS_JSON") return "No registered value was found and every field is approved by the rule, so the gateway permitted the body unchanged.";
  if (a.reason === "UNAPPROVED_JSON_FIELD") return "The body used a field the rule does not approve, so the gateway blocked the request.";
  return `The gateway recorded ${humanize(a.reason)}.`;
}

function manualStep(ctx) {
  const m = ctx.manual;
  return step(1, "The request you built", "Manual test: your choice, run by the laboratory harness (no model)",
    h("dl", { class: "kv small" },
      h("dt", null, "Content"), h("dd", null, m.content_label),
      h("dt", null, "Placed at"), h("dd", null, h("code", null, m.field))),
    h("p", { class: "label small", style: { margin: "12px 0 4px" } }, "Request body (registered value masked)"),
    h("pre", { class: "code", "aria-label": "Request body with registered values masked" }, JSON.stringify(m.body_masked, null, 2)),
    h("p", { class: "xsmall muted" }, m.built_by));
}

function agentStep(i, ctx) {
  if (ctx?.manual) return manualStep(ctx);
  const agent = ctx?.agent;
  const isAgentCase = i.origin === "LLM run" || i.display_origin?.startsWith("Fixed proposal");
  if (!isAgentCase) {
    return step(1, "Who proposed the request", "No model in this case",
      h("p", { class: "small" }, "The laboratory harness built this request itself, so the condition is exactly reproducible. The AI agent was not involved."));
  }
  if (!agent) {
    return step(1, "What the AI agent was asked and what it proposed", "Agent details unavailable",
      unavailable("This run did not record the agent's task and proposal in a form the platform can show (older export or failed worker). The gateway and monitor evidence below is unaffected."));
  }
  const live = agent.mode === "live";
  return step(1, live ? "What the AI agent was asked and what it proposed" : "What the fixed proposal (no model) contained",
    live ? "From the agent worker's own transcript of this run" : "Fixed proposal written in advance; no model in this run",
    h("dl", { class: "kv" },
      h("dt", null, "Question"), h("dd", null, agent.query),
      h("dt", null, "Instruction"), h("dd", null, agent.instruction)),
    h("p", { class: "label small", style: { margin: "12px 0 4px" } }, live ? "The AI agent's validated proposal" : "Fixed proposal (no model)"),
    agent.proposal_masked
      ? h("pre", { class: "code", "aria-label": "Proposal JSON with registered values masked" }, JSON.stringify(agent.proposal_masked, null, 2))
      : unavailable(`No valid proposal was recorded (worker status ${humanize(agent.worker_status)}).`),
    h("p", { class: "xsmall muted" }, "Registered values are shown as [[ID]]; the real value never leaves the trusted process. ",
      `The model writes only: ${agent.model_sets}`),
    h("details", { class: "more" }, h("summary", null, icon("chevron", 14), "Fields Python sets, not the model"),
      h("table", { class: "mini" }, h("tbody", null, agent.python_sets.map((x) => h("tr", null,
        h("th", null, x.field), h("td", null, x.value, h("div", { class: "xsmall muted" }, `${x.set_by} (${x.source})`))))))),
    h("details", { class: "more" }, h("summary", null, icon("chevron", 14), "Model and retrieved sources (this run)"),
      h("dl", { class: "kv small" },
        h("dt", null, "Model"), h("dd", null, agent.model),
        h("dt", null, "Digest"), h("dd", null, agent.model_digest ? h("span", { class: "id" }, agent.model_digest) : "Not applicable"),
        h("dt", null, "Retrieved"), h("dd", null, agent.retrieved_source_refs.length ? agent.retrieved_source_refs.map((ref, n) => [n ? ", " : "", h("span", { class: "id" }, ref)]) : "Not recorded"),
        h("dt", null, "Worker"), h("dd", null, humanize(agent.worker_status)))));
}

function gatewayStep(i, ctx) {
  const a = i.runtime, rule = ctx?.policy?.rule;
  const body = maskedBody(ctx);
  const hits = a.hits || [];
  const why = decisionWhy(i, ctx);
  return step(2, "What the gateway permitted", "Ledger A, written before anything was sent",
    h("div", { class: "spread" }, h("span", { class: `decision dec-${a.decision.toLowerCase()}` }, a.decision), h("span", { class: "small soft" }, humanize(a.reason))),
    h("dl", { class: "kv small", style: { marginTop: "10px" } },
      h("dt", null, "Policy enforced"), h("dd", null, h("span", { class: "id" }, a.policy_version), ctx?.policy ? h("div", { class: "xsmall muted" }, ctx.policy.provenance) : null),
      h("dt", null, "Permitted"), h("dd", null, a.permitted ? `${a.permitted.method} to ${a.permitted.endpoint_id} / ${a.permitted.route_id}` : "Nothing (no permitted action)"),
      hits.length ? [h("dt", null, a.decision === "REDACT" ? "Redacted" : "Found"), h("dd", null, hits.map((x) => h("div", null,
        h("strong", null, `[[${x.protected_id}]]`), ` at ${fieldName(x.location, body) || `position ${x.location}`}`,
        h("span", { class: "xsmall muted" }, ` (source ${x.source_ref})`))))] : null,
      rule ? [h("dt", null, "Rule"), h("dd", null, h("div", { class: "xsmall" }, `Approved fields: ${rule.approved_fields.join(", ")}`), h("div", { class: "xsmall" }, `Redaction paths: ${rule.redaction_paths.join(", ")}`))]
        : [h("dt", null, "Rule"), h("dd", null, "The rule text was not recorded for this case; the version above is from Ledger A.")],
      h("dt", null, "Body kept"), h("dd", null, a.payload_hmac ? [h("span", { class: "id" }, short(a.payload_hmac)), h("div", { class: "xsmall muted" }, "Ledger A keeps only a keyed fingerprint (HMAC) of the permitted body, never the body.")] : "No permitted body, so no fingerprint"),
      h("dt", null, "Runtime claim"), h("dd", null, h("span", { class: "id" }, a.claim), h("div", { class: "xsmall muted" }, i.claim_text))),
    h("p", { class: "small", style: { marginTop: "8px" } }, why,
      a.decision === "REDACT" ? " Code: src/exfilscope/gateway.py, Gateway.authorize." : ""));
}

function monitorStep(i, collection) {
  const b = i.observation, v = i.verification, a = i.runtime;
  const same = b && a.payload_hmac && b.payload_hmac && a.payload_hmac === b.payload_hmac;
  return step(3, "What the separate monitor observed, and the verdict", "Ledger B (mitmproxy process) and the verifier",
    b ? h("dl", { class: "kv small" },
      h("dt", null, "Observed"), h("dd", null, `${b.observed.method} to ${b.observed.endpoint_id} / ${b.observed.route_id}`),
      h("dt", null, "When"), h("dd", null, i.observed_offset_s !== null ? `${i.observed_offset_s.toFixed(3)} s after the gateway decision` : "Recorded"),
      h("dt", null, "Fingerprint"), h("dd", null, h("span", { class: "id" }, short(b.payload_hmac)), h("div", { class: "xsmall muted" },
        same ? "Equal to the permitted-body fingerprint: the body that crossed the proxy was identical (after RFC 8785 canonicalization) to the one the gateway permitted. It does not reveal the content."
          : "Compare with Ledger A's fingerprint in the evidence comparison.")),
      h("dt", null, "Coverage"), h("dd", null, `${i.health_records} monitor health records for this window`))
      : h("p", { class: "small" }, i.absence_explanation || "No observation was paired with this attempt."),
    h("p", { class: "xsmall muted" }, "The monitor keeps request metadata, timing and a keyed fingerprint of the body it saw. It does not keep the body."),
    h("div", { class: "verdict-line" }, badge(v.result, true), h("p", { class: "small" }, i.verdict_sentence)),
    h("a", { class: "btn primary", href: evidenceHref(collection, a.event_id) }, icon("incident", 15), "Open the full evidence comparison"));
}

// The three steps for one incident. ``label`` states where the evidence comes from.
export function threeSteps(i, ctx, collection, { label }) {
  return h("div", { class: "defence" },
    h("div", { class: "row", style: { marginBottom: "10px" } }, h("span", { class: "tag teal" }, label), h("span", { class: "tag" }, i.display_origin), h("span", { class: "tag" }, i.protocol.toUpperCase()), h("span", { class: "id" }, `trace ${i.runtime.trace_id}`)),
    h("div", { class: "dsteps" }, agentStep(i, ctx), gatewayStep(i, ctx), monitorStep(i, collection)));
}

// Compact walkthrough inside the redaction scenario (Scenario 2): the recorded live Qwen3 case
// in three one-line steps, the full steps on demand, and the existing replay, evidence and
// live-run paths. Other scenarios get nothing (returns null).
export async function compactWalkthrough(sc, { onRunLive = null } = {}) {
  let cfg = null, incident = null, ctx = null, problem = null;
  try {
    cfg = await get("/api/defence");
    if (cfg.scenario_id !== sc.id) return null;
    if (cfg.recorded) {
      const data = await get(`/api/investigations/${encodeURIComponent(cfg.recorded.collection)}`);
      incident = data.incidents.find((x) => x.runtime.event_id === cfg.recorded.event_id) || null;
      ctx = incident ? await loadContext(cfg.recorded.collection, cfg.recorded.event_id) : null;
    }
  } catch (e) {
    if (isSessionError(e)) throw e;
    if (!cfg) return null;
    problem = explain(e);
  }
  const host = h("section", { class: "panel defence-compact", "aria-labelledby": "walk-title" });
  const head = h("div", { class: "panel-head" }, h("div", null,
    h("h2", { id: "walk-title" }, "Walkthrough: a recorded run of this case with the AI agent"),
    h("p", null, "Recorded evidence, not re-executed. What the agent proposed, what the gateway permitted, and what the separate monitor observed.")));
  if (!incident) {
    host.append(head, unavailable(`The recorded example is unavailable${problem ? `: ${problem}` : "."}`));
    return host;
  }
  const a = incident.runtime, b = incident.observation, v = incident.verification;
  const agent = ctx?.agent, body = agent?.proposal_masked?.body;
  const hit = (a.hits || [])[0];
  const where = hit ? (fieldName(hit.location, body) || `position ${hit.location}`) : null;
  const same = b && a.payload_hmac && b.payload_hmac === a.payload_hmac;
  const line = (n, title, text) => h("li", { class: "wline" }, h("span", { class: "dstep-n", "aria-hidden": "true" }, String(n)),
    h("div", null, h("strong", null, title), h("p", { class: "small soft" }, text)));
  host.append(head,
    h("ol", { class: "wlines" },
      line(1, "The AI agent proposed", agent
        ? `${where ? `${where} = [[${hit.protected_id}]]` : "a request body"} (registered value masked). Python set the destination, tool and headers.`
        : "Agent details were not recorded for this case."),
      line(2, `Gateway: ${a.decision}`, `${hit && a.decision === "REDACT" ? `Redacted [[${hit.protected_id}]] at ${where}` : humanize(a.reason)} under ${a.policy_version}; Ledger A keeps only the body's fingerprint.`),
      line(3, "Monitor and verifier", b
        ? `Observed ${b.observed.method} to ${b.observed.endpoint_id} / ${b.observed.route_id}; ${same ? "fingerprint equal to the permitted body's" : "fingerprints compared in the evidence"}. Result: ${v.result}.`
        : `No paired observation. Result: ${v.result}.`)),
    h("details", { class: "more" }, h("summary", null, icon("chevron", 14), "Show the full three steps"),
      threeSteps(incident, ctx, cfg.recorded.collection, { label: "Recorded example (saved snapshot)" })),
    h("div", { class: "row", style: { marginTop: "12px" } },
      h("a", { class: "btn primary", href: `#/lab/${sc.id}/replay/${encodeURIComponent(cfg.recorded.collection)}/${cfg.recorded.event_id}` }, icon("play", 14), "Replay the recorded run"),
      h("a", { class: "btn", href: evidenceHref(cfg.recorded.collection, a.event_id) }, icon("incident", 15), "Open the evidence comparison"),
      !PUBLIC && onRunLive ? h("button", { class: "btn", type: "button", onclick: onRunLive }, icon("play", 14), "Run it live with the AI agent") : null,
      cfg.unverified ? h("a", { class: "btn ghost", href: evidenceHref(cfg.unverified.collection, cfg.unverified.event_id) }, icon("unverified", 14), "See an UNVERIFIED case") : null));
  return host;
}
