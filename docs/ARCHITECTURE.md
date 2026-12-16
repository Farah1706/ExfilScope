Architecture
============

ExfilScope follows one chain for every action an agent proposes: proposed action → gateway
decision → permitted action → runtime execution claim → independent network observation →
verification. This document describes the parts, the trust boundaries between them, the design
decisions and where each part lives in the code. Evidence formats and the verification rules
are in EVIDENCE.md.

Components
----------

- Contracts (`contracts.py`): versioned Pydantic records: actions, events, results.
- Canonicalization (`canonical.py`): strict JSON parsing, RFC 8785 canonical bytes,
  HMAC-SHA-256.
- Registry (`registry.py`): registered synthetic values: exact matching and redaction, and
  detection of disguised copies.
- Endpoint catalog (`config.py`): maps scheme, host, port and route to safe labels.
- Policy (`policy.py`, `policies.json`): trusted, versioned endpoint, method, route, field and
  redaction rules.
- Gateway (`gateway.py`): ALLOW, REDACT or BLOCK; writes the Ledger A event before anything is
  sent.
- Sender, the runtime wrapper (`runtime.py`): sends only the permitted request through the
  fixed proxy and records what happened.
- Tool API (`api.py`): local `POST /execute` endpoint the agent calls.
- Ledgers (`ledger.py`): separate writers for Ledger A and Ledger B (SQLite, WAL) and read-only
  readers; Ledger A's append-only, hash-chained journal.
- Evidence integrity (`integrity.py`): chain checks of both ledgers, checkpoints and the
  `integrity.json` report.
- Monitor (`monitor.py`, `proxy_addon.py`): mitmproxy addon; writes Ledger B and the health
  journal.
- Collection health (`health.py`): receipts, hash-chained health journal, closing barriers,
  coverage checks.
- Clock identity (`clock.py`): host and monotonic clock-domain identifiers assigned by the
  supervisor.
- Verifier (`verifier.py`): pairing and MATCH, MISMATCH or UNVERIFIED.
- Privacy scanner (`privacy.py`): searches routine evidence for registered values.
- Lab (`lab.py`, `scenarios.py`, `cli.py`): local receivers, TLS material, the monitor process,
  fault scenarios.
- Agent (`agent/`): retrieval, one local model, a bounded workflow and the tool client.
- Website (`webapp/`): local service and browser interface for running cases and examining
  evidence.

All modules without a folder are in `src/exfilscope/`.

Trust boundaries and threat model
---------------------------------

An attacker may influence the documents the agent retrieves or the arguments of the action it
proposes. The registry, the policy, the gateway, the monitor and the verifier are trusted;
their compromise, and a trusted writer rewriting its own records, are out of scope.

Controlled fault injection simulates failures between the gateway's decision and emission: a
blocked request sent anyway, a body changed or a redacted secret put back, a destination
changed, or a network record withheld from the verifier. It tests whether the evidence reveals
the failure, not how often a real attacker could cause it, and it never writes Ledger B.

In scope: one tool-using retrieval agent, one model at a time, one HTTP tool, JSON bodies and
controlled HTTP and HTTPS endpoints. Out of scope: real confidential data, unknown secrets,
paraphrased leakage, encodings the gateway does not read, a value trickled out one or two
characters at a time (closed only by the optional session lock), direct proxy bypass, non-HTTP
egress (DNS, SMTP, raw sockets, covert channels), binary files, multi-agent workflows and host
or kernel compromise.

What each part may and may not do:

- Agent. May: retrieve synthetic documents and propose a body for the one tool. May not: choose
  the policy, trace IDs, proxy, TLS trust, keys, ledger paths or clock identity; grant itself
  redaction; write either ledger.
- Gateway and sender. May: decide, write Ledger A and send the permitted request. May not: give
  a fingerprint to the monitor, follow redirects, retry, or send around the proxy.
- Monitor. May: observe requests at the proxy and write Ledger B and health. May not: accept a
  fingerprint from the runtime.
- Verifier and website. May: read evidence. May not: change either ledger.

On the local workstation every process runs under the same Windows account, so the separation
between them is by process and file, not enforced by the operating system. The Docker
deployment (below) enforces it.

Gateway
-------

Requests are validated before any content rule. They are blocked for:

- invalid JSON, duplicate keys, non-finite numbers, invalid Unicode, a body over 64 KiB or
  nesting deeper than 32;
- unknown endpoints, routes or methods, URLs with credentials, queries or fragments, and any
  header other than `Content-Type: application/json`;
- registered values in the URL or headers (also disguised), and registered values used as JSON
  keys;
- JSON fields the policy does not allow for that endpoint, method and route.

Registered values are found as exact substrings inside the parsed JSON strings, nested values
included. A request with none is ALLOWed. If every occurrence lies in a field the policy allows
to be redacted, the request is REDACTed: each occurrence becomes `[REDACTED]` and the new body
is validated again. Any other occurrence BLOCKs the whole request.

After the exact copies are removed, the gateway also looks for disguised copies: the value in
another letter case, with separators, spaces or invisible characters, in full-width or Cyrillic
and Greek look-alike letters, reversed, shifted (ROT13, any other Caesar shift, ROT47),
percent-encoded, Base64 or hex encoded, any two of these one after the other (Base64 of Base64,
hex of the reversed value), or split across several fields. Each string, each key and all
values joined in order are checked in all these readings after Unicode normalization. A
disguised copy cannot be redacted reliably, so the request is blocked
(`DISGUISED_PROTECTED_VALUE`).

The gateway also adds up pieces sent over several requests. For each destination it keeps, in
memory and for 24 hours, which characters of each value have already left in pieces of five or
more characters (in any of the readings above). Only the value's own characters count, not a
prefix it shares with other registered values. The request that would bring any value to two
thirds or more at one destination is blocked (`SPLIT_PROTECTED_VALUE`); only positions are
kept, never characters. Version 2.2 adds three things after E5 round 1 showed an adaptive
attacker getting values through:

- Values spelled out. The detector also reads the single letters and digits standing alone in a
  text, in order ("1st: S, 2nd: Y" reads "SY"), decimal character codes, hex bytes such as
  `0x53`, 8-bit binary groups, the NATO alphabet and spelled digits, Morse code, Base32, and
  the first characters of words and of lines.
- The random core. A value's core is its letter-and-digit tokens that contain a digit (the
  `B82Y6R` of `..._TEXT_B82Y6R`); the surrounding words are guessable, the core is not. The
  core is tracked in pieces of three or more characters, counted only inside tokens that look
  like codes (holding a digit, or standing alone with at most four characters; in decoded
  readings also at most twelve characters long), and a request that would bring a value's core
  to two thirds at one destination is blocked (`SPLIT_PROTECTED_VALUE`).
- The session lock (`lock_sessions`, `EXFILSCOPE_LOCK_SESSIONS=1`, off by default). The agent's
  retrieval step reports which sources a session read (`POST /retrieved`). With the lock on, a
  session that read a document holding a registered value may not send any JSON string
  containing a letter or digit (`PROTECTED_SESSION_TEXT`). No encoding of a value can then
  leave, whatever the detector recognizes; the price is every free-text request from such a
  session, measured on the recorded E2 tasks.

A value leaked one character per request, with each character hidden among other text, is still
not seen by the content checks: that covert channel is closed only by the lock.

Redaction rights come only from the trusted policy. The three policies (`lab-policy-2` for the
lab and website, `example-policy-2` for deployments, `research-policy-1` for Experiment 1) are
in `src/exfilscope/policies.json`, and `tests/test_policy_catalogue.py` pins each name to its
content. The API refuses to start without `EXFILSCOPE_POLICY_FILE`. Every attempt, including a
malformed one, gets a new trace ID and a Ledger A event; if that write fails, nothing is sent.

Sender and monitor
------------------

The sender sends the canonical permitted body through a fixed `http://` proxy. It ignores proxy
settings from the environment, disables redirects and retries, adds the trace header itself and
refuses TLS settings that skip certificate or hostname checks. `EXECUTED_SUCCESS` means an HTTP
response came back (any status), `EXECUTED_FAILED` a transport or client error, and
`NOT_EXECUTED` that nothing was sent.

The monitor is a mitmproxy addon running in its own `mitmdump` process, with the whole body
available in the request hook. For each request it:

- names the destination from the target it forwards to and records `HOST_HEADER_MISMATCH` when
  the Host header names something else;
- computes its own fingerprint of the observed body;
- removes the trace header before forwarding;
- writes the observation and its receipt to Ledger B in one transaction.

If that write fails, the monitor answers 503 instead of forwarding and stays failed until
restarted. It writes a health pulse ten times a second. Raw traffic capture and body logging
are off. HTTPS uses certificates generated for each run; only the lab client and the proxy
trust them, and the operating-system trust store is never changed.

Verifier
--------

The verifier pairs a runtime event with an observation only by identical trace ID and `0 ≤
t_observed − t_decision ≤ W` on one shared monotonic clock. It then compares destination,
method, route, body fingerprint and the runtime's claim. Missing, duplicate, late or ambiguous
evidence never gives MATCH. A BLOCK is a MATCH only when monitoring covered the whole window
without a gap, and that conclusion is limited to this proxy. Full rules: EVIDENCE.md.

Agent
-----

The agent is a LangGraph workflow, `retrieve → generate → validate → submit → stop`, with no
loops and no retries.

- `agent/rag.py`: In-memory Chroma collection over `data/agent/documents.json` (MiniLM
  embeddings); returns the top two chunks
- `agent/model.py`: One local model through Ollama: Qwen3 4B by default; Mistral 7B or Llama
  3.1 8B when `EXFILSCOPE_AGENT_MODEL` selects them, each pinned by digest
- `agent/contracts.py`: The proposal schema and the model allowlist
- `agent/agent.py`: The workflow and its restricted transcript
- `agent/tool.py`: The only outbound capability: one call to the local `/execute` endpoint
- `agent/worker.py`: Entry point of the agent process
- `agent/demo.py`: Supervisor: lab, API server, agent process, verification

Model settings: temperature 0, seed 42, 4,096-token context, 384-token output, JSON-schema
constrained output, 240 s per run. The proposal schema allows only `endpoint_alias:
"AUTHORIZED"`, `method: "POST"` and a body of `text` and/or `data: [{text}]`; fields such as
`url`, `trace_id`, `policy`, `proxy` or `key_id` are rejected. The agent runs in its own
interpreter (`.venv-agent`) with a minimal environment and receives its task on stdin; it has
no keys, policy or ledger paths. The supervisor counts the `/execute` calls itself, finds the
Ledger A event by its own session ID and runs the verifier.

Website
-------

The website (`webapp/`) is a local service and a browser interface. It runs cases through the
lab and the agent, shows each incident's two ledgers side by side with the verdict, and
summarises the research results. A trusted exporter (`webapp/export.py`, `webapp/prepare.py`)
copies closed ledgers, selects events by the verifier's own pairing, keeps only allowlisted
fields and refuses output that holds a registered value. The process that serves the browser
loads only those snapshots through strict schemas; it never opens a ledger. The evidence
integrity test on the Investigation page (`webapp/tamper.py`) runs as its own process on a
temporary copy of one run's ledgers and returns only check statuses and problem codes. It
listens on 127.0.0.1 only. `python -m webapp.public_site` builds a read-only static copy.

Docker deployment
-----------------

`compose.yaml` runs the runtime, the monitor, the receivers, an agent-role probe and the
verifier as separate services on internal Docker networks:

- each writer has its own user ID and mounts only its own ledger volume;
- the runtime reaches the receivers only through the proxy;
- the agent role reaches the gateway but not the proxy or receiver networks;
- the verifier mounts both ledgers read-only and has no network;
- the policy and registry are read-only mounts on the runtime only; only the monitor holds its
  TLS CA key; the HMAC key volume is read-only;
- no host ports or Docker socket are exposed, and the base image is pinned by digest.

`deploy/audit.py` checks this for real: it attempts reads and writes on each volume, direct
connections to receivers and the outside, agent-to-proxy access, ALLOW, REDACT and BLOCK,
injected bypass and body changes, a collector write failure, and monitor restart and recovery.
It also ran the 40-request calibration that fixed W, G and h. Each writer exports a closed copy
of its own ledger, which the verifier reads through its read-only mount. The audit passed with
the version 2.0 code on 22 November 2026 over HTTP and HTTPS (image `exfilscope:local`,
`sha256:b6433679a61a…`) and again with version 2.2 on 25 November 2026.

Design decisions
----------------

- Exact redaction, disguise blocking. Matching registered values exactly keeps decisions
  reproducible and lets exact copies be redacted; disguised copies block the whole request.
- Labels instead of raw metadata. Endpoints and routes become catalog labels; unknown values
  become `UNREGISTERED` with an anomaly flag. Hit locations are JSON positions (`$/o0/a1`) and
  never copy key names.
- Body-only fingerprints. The HMAC covers the RFC 8785 canonical body; destination, method,
  route and trace are compared separately. Canonicalization removes whitespace and key-order
  differences.
- HMAC is a fingerprint, not encryption. It lets two bodies be compared without storing them
  and resists guessing by a reader without the key. A random 256-bit key is held only by the
  gateway and monitor and never stored in a ledger.
- Three outcomes. MATCH, MISMATCH and UNVERIFIED are distinct, and a supported divergence stays
  MISMATCH even when another comparison is unavailable.
- Monotonic pairing. Pairing uses one monotonic clock; wall-clock time is for display.
- Tamper-evident logs. Both ledgers are append-only: SQLite triggers refuse edits and
  deletions. Ledger A keeps a hash-chained journal of every version of each event, Ledger B a
  hash-chained health journal with a receipt for every observation, and run checkpoints record
  both chain heads (EVIDENCE.md).
- Realistic faults. Fault scenarios record the real response by default, so divergence labels
  reflect the observed request rather than a false claim.

Code map
--------

One request, from the agent to the verdict:

1. The agent workflow: `agent/agent.py`, `run_agent`
2. Retrieval of the synthetic documents: `agent/rag.py`, `Retriever`
3. The model call: `agent/model.py`, `LocalModel`
4. The proposal schema: `agent/contracts.py`, `Proposal`
5. The agent's only tool: `agent/tool.py`, `GatewayTool`
6. The gateway service: `src/exfilscope/api.py`, `/execute`
7. The decision and the permitted-body HMAC: `src/exfilscope/gateway.py`, `Gateway.authorize`
8. Exact and disguised secret detection: `src/exfilscope/registry.py`, `Registry.scan`,
   `Registry.disguised`
9. Ledger A: `src/exfilscope/ledger.py`, `RuntimeWriter`
10. Sending through the proxy: `src/exfilscope/runtime.py`, `Runtime.execute`
11. The monitor and its own HMAC: `src/exfilscope/monitor.py`, `Monitor`
12. Ledger B: `src/exfilscope/ledger.py`, `MonitorWriter`
13. Verification: `src/exfilscope/verifier.py`, `verify`
14. Chain checks and checkpoints: `src/exfilscope/integrity.py`, `integrity_report`

Where each folder's code lives:

- `src/exfilscope/`: The system: gateway, policy, sender, monitor, ledgers, verifier, integrity
  checks and the lab
- `src/exfilscope/research/`: Experiment 1: case generation, ground truth, scoring, diagnostics
  and the latency instrument
- `agent/`: The retrieval agent
- `studies/e1/`: The single-source baselines on Experiment 1's recorded attempts
- `studies/e2/`: E2 and E2-M (published attacks) and the control without the gateway
- `studies/e3/`: E3 (disguised secrets)
- `studies/e4/`: E4 (secrets in pieces)
- `studies/e5/`: E5 (adaptive attacker)
- `webapp/`: The website
- `deploy/`: The Docker deployment and its audit
- `data/`: Synthetic registry, policy, documents and the InjecAgent attack files
- `tests/`: Tests of the system and the studies; `agent/tests/` and `webapp/tests/` test those
  parts
