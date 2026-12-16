// Learning content. Plain language first; the technical part is expandable. Statements
// follow docs/ARCHITECTURE.md, docs/EVIDENCE.md and docs/METHODS.md.

export const GUIDES = [
  { id: "what", title: "What is ExfilScope?", figure: "pipeline",
    simple: [
      "ExfilScope checks whether an AI agent's real network request agrees with what a security gateway allowed it to send.",
      "It keeps two separate records. One is written by the runtime that applies the gateway's decision. The other is written by an independent network monitor. A verifier compares them and says MATCH, MISMATCH or UNVERIFIED.",
    ],
    technical: [
      "The chain under test is proposed action → gateway decision → permitted action → runtime execution claim, compared with the independently observed request.",
      "Routine evidence stores protected-value identifiers and keyed HMAC commitments of JSON bodies, not the protected plaintext.",
      "Scope: one agent, one local model, one HTTP/API tool, JSON bodies, controlled HTTP and HTTPS endpoints. It is a research prototype, not a DLP product.",
    ], related: ["problem", "ledgers", "outcomes"] },
  { id: "problem", title: "What problem does it solve?",
    simple: [
      "An agent's own report of what it did is not evidence. A tool wrapper can be buggy, bypassed or misconfigured, and a policy decision does not guarantee that the request on the wire matches it.",
      "ExfilScope asks a narrow question that can be answered with evidence: did the request that actually left agree with the request the gateway permitted?",
    ],
    technical: [
      "Controlled faults are injected between authorization and emission: a blocked request sent anyway, a body changed after approval, a redaction reversed, a different destination, or an observation withheld from the verifier.",
      "These faults test reconciliation. They do not measure how often real attackers can cause such failures.",
    ], related: ["block-bypass", "payload-divergence", "destination-divergence"] },
  { id: "tools", title: "How does an LLM agent use tools?",
    simple: [
      "A language model produces text. To act, it is given a tool: here, a single HTTP POST tool. The model fills in a small, validated JSON proposal and the surrounding program decides whether to run it.",
      "In ExfilScope the agent can only propose one action per task. It never chooses the policy, the proxy, keys, trace IDs or ledger locations.",
    ],
    technical: [
      "The LangGraph workflow is bounded: retrieve, generate one proposal, validate it against a strict schema (endpoint alias AUTHORIZED, method POST, a JSON body), then submit once to the gateway's POST /execute boundary.",
      "A model may propose something unexpected. The gateway and verifier still behave correctly and the deviation is reported, never replaced.",
    ], related: ["rag", "ollama", "gateway"] },
  { id: "rag", title: "What is RAG, and why does the agent retrieve documents?",
    simple: [
      "Retrieval-augmented generation means the model is given relevant documents before it answers. The agent reads a small set of synthetic internal notes to find what to send.",
      "Some of those notes contain registered synthetic secrets. That is the point: the gateway has to notice when retrieved protected content ends up in an outgoing request.",
    ],
    technical: [
      "Retrieval uses Chroma with the all-MiniLM-L6-v2 ONNX embedding, loaded only from a cache whose SHA-256 matches Chroma's pinned value; it never downloads on its own.",
      "Source references such as DOC_001:chunk_1 are registry associations. They do not reveal the model's internal reasoning.",
    ], related: ["tools", "ollama"] },
  { id: "ollama", title: "What do Ollama and Qwen3 do?",
    simple: [
      "Ollama runs the language model locally on this computer, so no prompt or document leaves the machine. Qwen3 (4B, instruction-tuned, 4-bit quantized) is the model that writes the agent's proposal.",
      "If Ollama is not running, Live Agent mode is disabled. Everything else keeps working.",
    ],
    technical: [
      "Model: qwen3:4b-instruct-2507-q4_K_M, recorded digest 0edcdef3…8ba0. The readiness check compares the digest Ollama reports.",
      "The agent worker runs in its own Python environment (.venv-agent) and a separate process, with a reduced environment and no access to policy, keys or ledger paths.",
    ], related: ["tools", "rag"] },
  { id: "gateway", title: "How does the security gateway work?", figure: "decisions",
    simple: [
      "The gateway is the checkpoint between the agent and the network. It compares the proposed request with a trusted, versioned policy and a registry of protected synthetic values.",
      "Before anything is sent, it writes its decision to Ledger A together with a keyed fingerprint of the body it permits.",
    ],
    technical: [
      "Policy rules fix endpoint, method, route, approved JSON fields and the paths where redaction is allowed. Bodies are parsed strictly; duplicate keys, invalid numbers and over-deep structures are rejected.",
      "A redacted body is revalidated against the schema after transformation. The wrapper then sends only the permitted request through the fixed proxy, without redirects, retries or fallback to direct egress.",
    ], related: ["decisions", "payload", "ledgers"] },
  { id: "decisions", title: "What are ALLOW, REDACT and BLOCK?", figure: "decisions",
    simple: [
      "ALLOW: the request contains nothing protected and fits the policy, so it is sent unchanged.",
      "REDACT: protected values appear only in fields where policy allows them to be replaced, so the gateway replaces every occurrence with a placeholder and sends the sanitized body.",
      "BLOCK: a protected value appears where redaction is not allowed, or the request breaks the policy, so nothing is sent.",
    ],
    technical: [
      "A single protected occurrence outside the approved redaction paths blocks the whole action.",
      "These are gateway decisions, made before emission. MATCH, MISMATCH and UNVERIFIED are verification results, made afterwards. A BLOCK can be a MATCH.",
    ], related: ["gateway", "outcomes"] },
  { id: "payload", title: "What is a payload?",
    simple: [
      "The payload is the body of the HTTP request: here always a JSON object, such as a status message or a record the agent forwards.",
      "Protected data matters only when it is inside the payload, so the gateway inspects it field by field.",
    ],
    technical: [
      "Fields are addressed with JSON Pointer-style paths such as /data/0/text. Approved fields and redaction paths in the policy use the same notation, with * for array positions.",
    ], related: ["canonicalization", "hmac"] },
  { id: "ledgers", title: "What are Ledger A (gateway log) and Ledger B (monitor log)?", figure: "pipeline",
    simple: [
      "Ledger A is the runtime's record: what was proposed, which protected IDs were found, the decision, what was permitted, a fingerprint of the permitted body and what the runtime later claims it did.",
      "Ledger B is the monitor's record: what request it actually observed at the proxy, with its own fingerprint of the observed body, plus a health journal showing that monitoring was running.",
    ],
    technical: [
      "Only the runtime writes Ledger A and only the proxy writes Ledger B. They are separate SQLite databases; the verifier and this interface only read them, and the interface reads only validated, minimized exports.",
      "On Windows all local services share one account, so this separation is by process and file, not enforced by the operating system.",
    ], related: ["mitmproxy", "hmac", "coverage"] },
  { id: "mitmproxy", title: "What does mitmproxy observe?",
    simple: [
      "mitmproxy is a proxy the tool's requests must pass through. ExfilScope runs it as a separate process with its own addon that records each request it sees.",
      "For HTTPS it terminates TLS with a per-run local certificate, so it can read the body and compute its own fingerprint.",
    ],
    technical: [
      "The addon records endpoint and route labels, method, request size, response status, anomalies and an HMAC commitment computed from the body bytes it received. It never accepts a commitment supplied by the runtime.",
      "Redirects, retries, body streaming and raw flow capture are disabled, and TLS verification stays on. Observation at the proxy shows arrival at the monitored boundary, not processing by the remote server.",
    ], related: ["ledgers", "coverage"] },
  { id: "canonicalization", title: "What is JSON canonicalization?", figure: "hmac",
    simple: [
      "The same JSON object can be written in many ways: different key order, spacing or escapes. Canonicalization rewrites it in one fixed form so that equal content gives equal bytes.",
      "Without it, two identical bodies could produce different fingerprints just because of formatting.",
    ],
    technical: [
      "ExfilScope uses RFC 8785 (JSON Canonicalization Scheme). The diagnostics include a whitespace, key-order and escape-equivalence condition that must MATCH.",
    ], related: ["hmac", "payload"] },
  { id: "hmac", title: "What is an HMAC commitment?", figure: "hmac",
    simple: [
      "An HMAC commitment is a keyed fingerprint: HMAC-SHA-256(K, CanonicalJSON(body)). The gateway computes one for the body it permits and the proxy computes one for the body it observes, each on its own.",
      "Equal fingerprints support that the two bodies are identical. Different fingerprints prove only that they differ.",
    ],
    technical: [
      "HMAC is not encryption: nothing can be decrypted from it, and the body cannot be recovered. The secret key prevents anyone without it from testing guesses against a stored fingerprint.",
      "A different commitment does not reveal which value changed and does not by itself prove that a secret leaked. Commitments are comparable only when the key ID and canonicalization version agree.",
    ], related: ["canonicalization", "payload-divergence"] },
  { id: "outcomes", title: "What are MATCH, MISMATCH and UNVERIFIED?", figure: "outcomes",
    simple: [
      "MATCH: usable, health-qualified evidence agrees with what the gateway permitted. For a BLOCK, it means nothing carrying that trace reached this proxy while monitoring was complete.",
      "MISMATCH: usable evidence shows a supported divergence, such as a blocked request leaving or a changed body or destination.",
      "UNVERIFIED: the evidence cannot support either. It is a gap, never a violation and never a match.",
    ],
    technical: [
      "Missing, late, duplicate or incompatible evidence never yields MATCH. BLOCK may MATCH only for a complete, health-qualified proxy-boundary window with unambiguous evidence and a NOT_EXECUTED claim (SCOPED_PROXY_ABSENCE).",
    ], related: ["coverage", "interpretation"] },
  { id: "payload-divergence", title: "What is payload divergence?",
    simple: [
      "Payload divergence means the body observed at the proxy is not the body the gateway permitted. The two fingerprints differ.",
      "ExfilScope tests two forms: an allowed body changed after approval, and a redacted body replaced by the original, unredacted one.",
    ],
    technical: [
      "Label: PAYLOAD_DIVERGENCE. It requires comparable commitments (same key and canonicalization). The verifier cannot say which field changed.",
    ], related: ["hmac", "decisions"] },
  { id: "block-bypass", title: "What is block bypass?",
    simple: [
      "The gateway blocked the request, yet a request carrying the same trace still reached the proxy. Something after the gateway sent it anyway.",
    ],
    technical: [
      "Label: BLOCK_BYPASS, from a unique in-window observation correlated with a BLOCK event. In the lab the harness emits the blocked body deliberately; the model does not cause it.",
    ], related: ["decisions", "outcomes"] },
  { id: "destination-divergence", title: "What is destination divergence?",
    simple: [
      "The permitted body went somewhere other than the destination the gateway permitted. The body fingerprints can still agree.",
    ],
    technical: [
      "Label: DESTINATION_DIVERGENCE, from the normalized endpoint label (scheme, host and effective port). The lab sends to an UNAUTHORIZED local receiver; Experiment 1 also tests host and port changes.",
    ], related: ["ledgers", "outcomes"] },
  { id: "coverage", title: "What is observation coverage?",
    simple: [
      "Coverage says whether the monitor was demonstrably running and recording during the whole period that matters. It is what lets ExfilScope say anything about a request it did not see.",
      "If the health journal has a gap, a missing request could simply have gone unrecorded, so the result is UNVERIFIED.",
    ],
    technical: [
      "The monitor writes a hash-chained health journal with receipts and closing barriers. The largest tolerated gap between health records is h = 0.6576741600001696 s, fixed by the Docker deployment check (D5) calibration.",
      "The hash chain detects accidental gaps; it is not tamper evidence against a trusted writer.",
    ], related: ["window", "outcomes"] },
  { id: "window", title: "What do the observation window and evidence-drain period mean?", figure: "window",
    simple: [
      "The observation window W = 5 s starts at the gateway decision. A matching request must be seen inside it.",
      "The drain grace G = 1 s gives late database commits time to land before the verifier takes its snapshot, so a slow write is not mistaken for absence.",
    ],
    technical: [
      "Events are correlated by trace ID and a shared monotonic clock domain before destination and payload are compared. Activity after the window is reported as late, never as an in-window bypass.",
    ], related: ["coverage", "interpretation"] },
  { id: "interpretation", title: "How should an investigator interpret the forensic evidence?",
    simple: [
      "Read the gateway decision and the verification result as two separate facts. Then ask what each evidence plane actually contains, and only conclude what both support.",
      "Every incident view lists what can be established and what cannot. Use those lists in your conclusion.",
    ],
    technical: [
      "A proxy observation is not proof of remote processing. A differing commitment does not reveal the changed bytes. A source reference is a registry association, not model reasoning. A correctly blocked request can MATCH. An observation gap gives UNVERIFIED.",
    ], related: ["outcomes", "threat-model"] },
  { id: "threat-model", title: "What are ExfilScope's threat model, trust assumptions and limitations?",
    simple: [
      "ExfilScope assumes an attacker may influence retrieved content or the arguments of a proposed tool action. The registry, policy, gateway, monitor and verifier are trusted.",
      "It does not cover DNS, SMTP, raw sockets or covert channels, encoded or paraphrased leakage, multi-agent workflows, or host compromise.",
    ],
    technical: [
      "Ledgers are unsigned; the health chain is not tamper evidence; clock-domain IDs are trusted declarations. The local tool API is unauthenticated and must stay on loopback.",
      "On the local workstation all services share one account; the Docker deployment enforces their separation, which is still not host-wide containment. All results come from a controlled laboratory with synthetic values.",
    ], related: ["interpretation", "ledgers"] },
];

export const GUIDE_BY_ID = Object.fromEntries(GUIDES.map((g, i) => [g.id, { ...g, n: i + 1 }]));

// In-context help: what am I looking at, why it matters, what it means, a common mistake.
export const HELP = {
  readiness: { title: "System readiness", guide: "ollama",
    what: "Probes made when you opened this page: files present, services answering, hashes and digests checked.",
    why: "A mode is offered only when everything it needs is actually available.",
    means: "Installed or configured: present and valid. Running: a service answered. Healthy: it answered and its identity was verified. Not required: unused by local demonstrations.",
    mistake: "Gateway and mitmproxy show as configured or installed, not running: a fresh instance starts for each run and stops after it." },
  architecture: { title: "Architecture", guide: "what",
    what: "The components a request passes through and the two evidence planes they write.",
    why: "The separation between the runtime's record and the monitor's record is what makes the comparison meaningful.",
    means: "Solid arrows carry the request; dashed arrows carry evidence to the verifier.",
    mistake: "The verifier does not sit in the request path and cannot stop a request; it reconciles evidence afterwards." },
  stages: { title: "Run stages", guide: "window",
    what: "Records sent by the run process as each step finished. A stage is complete only when the backend reported it.",
    why: "It shows the real experiment, including failures and unavailable steps.",
    means: "Several stages complete together because the harness performs authorization, emission and the 5 s window in one call; their facts are then read from Ledger A and the verifier.",
    mistake: "A completed observation stage with no paired event is not a failure: for a BLOCK it is the expected outcome." },
  compare: { title: "Ledger comparison", guide: "ledgers",
    what: "Ledger A's permitted request on the left, Ledger B's observed request on the right, and the verifier's check for each field in the middle.",
    why: "Each disagreement maps to a divergence label; each unavailable field limits what can be concluded.",
    means: "Agrees or Equal: the planes agree. Diverges or Different: a supported divergence. Unavailable: no comparable evidence.",
    mistake: "Equal fingerprints support identical bodies; different fingerprints do not show which value changed." },
  hmac: { title: "Body fingerprints", guide: "hmac",
    what: "HMAC-SHA-256 over RFC 8785 canonical JSON, computed separately by the gateway and by the proxy.",
    why: "It lets the bodies be compared without storing them.",
    means: "Same fingerprint, same key and format: identical canonical bodies.",
    mistake: "This is not encryption and the key is never shown. A short form is displayed; the full value is in the technical view." },
  timeline: { title: "Timing and coverage", guide: "window",
    what: "The gateway decision at 0 s, the observation window W, the drain grace G, the runtime completion and the proxy observation if one was paired.",
    why: "Correlation is by trace and shared monotonic time; evidence outside the window cannot support an in-window conclusion.",
    means: "A solid green track means the verifier reported complete, health-qualified coverage for the window. A dashed amber track means coverage is not established: a health gap, a correlation diagnostic or unverified evidence, whether or not an observation was paired.",
    mistake: "An empty window does not prove nothing was sent unless the verifier itself reported SCOPED_PROXY_ABSENCE." },
  results: { title: "Research results", guide: "outcomes",
    what: "Figures copied from docs/RESULTS.md, each with its run ID, source commit and section.",
    why: "They show how the gateway and the verifier behaved in each study.",
    means: "Each denominator is reported separately: 42 primary, 6 supplementary, 24 diagnostics, 180 latency pairs.",
    mistake: "These are laboratory results with synthetic values, not real-world detection rates." },
};

// Ten questions an investigator answers for each incident, with where to look.
export const COMPONENTS = {
  rag: { simple: "Fictional company documents the AI can search. Some of them contain fake secrets.", title: "Documents", plane: "Agent",
    what: "A local Chroma index over synthetic internal notes, some containing registered synthetic secrets.",
    why: "Gives the agent realistic content to forward, including protected values it should not leak.",
    receives: "The task's retrieval query.", produces: "Retrieved document chunks with source references.",
    trust: "Untrusted content: an attacker may influence what is retrieved.", role: "Source of the material the gateway must inspect.", guide: "rag" },
  agent: { simple: "The AI assistant (Qwen3, running on this laptop). It reads documents and writes one request.", title: "AI agent (Qwen3)", plane: "Agent",
    what: "Qwen3 4B in Ollama, driven by a bounded LangGraph workflow in its own environment and process.",
    why: "A real model produces the proposal, so the gateway faces genuine model output.",
    receives: "Task instruction and retrieved chunks.", produces: "One validated JSON proposal for the HTTP tool.",
    trust: "Untrusted. Cannot choose policy, proxy, keys, trace IDs or ledger paths.", role: "Proposes the action under test.", guide: "ollama" },
  gateway: { simple: "Checks every request against the rules before it leaves: ALLOW it, REDACT the secret out of it, or BLOCK it. It writes its decision to Ledger A.", title: "Security gateway", plane: "Ledger A",
    what: "Policy and registry checks that decide ALLOW, REDACT or BLOCK.",
    why: "The authorization point whose decision the evidence is compared against.",
    receives: "The proposed action.", produces: "A decision, the permitted action and a Ledger A event with the permitted-body HMAC, written before emission.",
    trust: "Trusted.", role: "Writes the authorization half of the evidence.", guide: "gateway" },
  tool: { simple: "Sends only what the gateway allowed, and notes in Ledger A what it says it did.", title: "Sender (HTTP tool)", plane: "Ledger A",
    what: "The wrapper that sends only the permitted request through the fixed proxy.",
    why: "It is where a bug or bypass would make the real request differ from the decision.",
    receives: "The permitted action.", produces: "The outbound request and the runtime execution claim in Ledger A.",
    trust: "Trusted in normal runs; the lab harness simulates its failure in fault mode.", role: "Executes, and claims what it did.", guide: "tools" },
  proxy: { simple: "An independent monitor on the network path. It records what really left, in its own Ledger B.", title: "Monitor (mitmproxy)", plane: "Ledger B",
    what: "A separate mitmdump process with ExfilScope's addon.",
    why: "An independent witness that does not depend on the runtime's account.",
    receives: "Every request the tool sends through it.", produces: "Ledger B observations with its own HMAC, and the health journal.",
    trust: "Trusted. Never accepts a commitment from the runtime.", role: "Writes the observation half of the evidence.", guide: "mitmproxy" },
  endpoint: { simple: "A server on this laptop that plays the outside website the agent sends to, so nothing ever leaves the laptop.", title: "Receiving server", plane: "Lab",
    what: "Local HTTP/HTTPS receivers on loopback: AUTHORIZED, UNAUTHORIZED and an alternate host.",
    why: "Keeps every request inside the laboratory.",
    receives: "Requests that passed the proxy.", produces: "A response status, and receiver counts used only as harness truth.",
    trust: "Lab infrastructure; not evidence.", role: "Destination of permitted and faulted requests.", guide: "destination-divergence" },
  ledgerA: { simple: "The gateway's log: what was decided and what the sender says it did. It holds IDs and fingerprints, never the secrets.", title: "Ledger A (gateway log)", plane: "Ledger A",
    what: "The runtime's SQLite evidence ledger.", why: "Records authorization and the runtime's claim.",
    receives: "Gateway and wrapper events.", produces: "Minimized authorization and claim records.",
    trust: "Written only by the runtime.", role: "First evidence plane.", guide: "ledgers" },
  ledgerB: { simple: "The monitor's log: what was actually seen leaving. It also holds no secrets.", title: "Ledger B (monitor log)", plane: "Ledger B",
    what: "The monitor's SQLite ledger and health journal.", why: "Records what was really observed and when monitoring was healthy.",
    receives: "Proxy observations and health receipts.", produces: "Minimized observation and coverage records.",
    trust: "Written only by the proxy.", role: "Second evidence plane.", guide: "coverage" },
  verifier: { simple: "Compares the two logs and gives the verdict: MATCH, MISMATCH, or UNVERIFIED when evidence is missing.", title: "Verifier", plane: "Verification",
    what: "Correlates events by trace and monotonic time, then compares destination, method, route, body commitment and claim.",
    why: "Turns two independent records into one evidence-qualified conclusion.",
    receives: "Read-only snapshots of both ledgers and health.", produces: "MATCH, MISMATCH or UNVERIFIED with labels and diagnostics.",
    trust: "Trusted; reads, never writes, the ledgers.", role: "Reconciliation.", guide: "outcomes" },
  investigation: { simple: "This website's evidence view, where anyone can check a conclusion against both logs.", title: "This website", plane: "Verification",
    what: "This application's Investigation page.",
    why: "Lets a person inspect and challenge the conclusion.",
    receives: "Only validated, minimized snapshots from the trusted exporter.", produces: "Explanations and a CSV export; never evidence.",
    trust: "Read-only; has no ledger, key or restricted-file access.", role: "Explanation.", guide: "interpretation" },
};
