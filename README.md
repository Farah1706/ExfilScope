ExfilScope
==========

ExfilScope checks whether the HTTP request an AI agent actually sent matches what a security
gateway allowed it to send. It keeps two privacy-minimized evidence ledgers, one written by the
runtime and one by an independent proxy, and a verifier that compares them and concludes
MATCH, MISMATCH or UNVERIFIED. The evidence holds identifiers and keyed fingerprints of the
secrets, never the secrets themselves.

ExfilScope is a research prototype. It was evaluated in a controlled laboratory with synthetic
secrets and local endpoints; it is not a production data-loss prevention product.

| To                          | Open                                               |
|-----------------------------|----------------------------------------------------|
| Run the website             | Start-ExfilScope.cmd (double-click; steps below)   |
| Read the results            | docs/RESULTS.md                                    |
| Understand the design       | docs/ARCHITECTURE.md                               |
| Re-run the tests or a study | docs/SETUP.md                                      |


Running ExfilScope
------------------

1. Install Python 3.13 for Windows, 64-bit, from https://www.python.org/downloads/ and tick
   the "py launcher" option. For runs with the real AI model, also install Ollama from
   https://ollama.com and run `ollama pull qwen3:4b-instruct-2507-q4_K_M`; everything else
   works without it.
2. Extract the ZIP to a short location, for example C:\, which gives the folder C:\ExfilScope
   (Windows can fail on very long paths).
3. Double-click Start-ExfilScope.cmd. The first start installs ExfilScope into that folder (5
   to 10 minutes, internet needed); after that the website opens in your browser within
   seconds. Press Enter in the launcher window to stop it.

To run the tests (about one minute):

    powershell -ExecutionPolicy Bypass -File scripts\run-tests.ps1

Add `-Full` for every suite, including the real HTTP/HTTPS tests (about 20 minutes). Details
are in docs/SETUP.md.


How it works
------------

    Synthetic documents
            |
            v
    AI agent (LangGraph + local model)
            |  proposed action
            v
    Security gateway: ALLOW / REDACT / BLOCK  --------> Ledger A: decision + runtime claim
            |  permitted action                             |
            v                                               v
    Sender                                              Verifier  -->  MATCH / MISMATCH / UNVERIFIED
            |                                               ^
            v                                               |
    Independent mitmproxy monitor  -------------------> Ledger B: observation + health
            |
            v
    HTTP/HTTPS endpoint

1. The agent proposes one JSON HTTP request through its only tool.
2. The gateway checks it against a trusted policy and decides ALLOW, REDACT or BLOCK. Exact
   copies of a registered secret can be redacted; disguised copies (encoded, re-cased, split
   across fields) are blocked. The decision and an HMAC-SHA-256 fingerprint of the permitted
   body go to Ledger A before anything is sent.
3. The sender sends only the permitted request, through a fixed proxy, and records what
   happened.
4. A separate mitmproxy process observes the request, computes its own fingerprint and writes
   Ledger B and a health journal.
5. The verifier pairs the records by trace ID and a time window on one clock, then compares
   destination, method, route, body fingerprint and the runtime's claim.

The three outcomes:

- MATCH: the evidence is complete and agrees with what was permitted.
- MISMATCH: the evidence shows a real divergence (a blocked request left, the body or
  destination changed, or the runtime's claim contradicts the observation).
- UNVERIFIED: the evidence cannot decide; it is reported as a gap, never as a leak or as a
  match.

Both ledgers are append-only and tamper-evident: the database refuses edits and deletions.
Ledger A keeps a hash-chained journal of every decision, Ledger B a hash-chained health journal
with a receipt for every observation, and each run records checkpoints of both chains. The
website shows the integrity check of every exported run.


Results
-------

All results come from the controlled laboratory with synthetic secrets; they describe the
system under these conditions, not real-world attack rates. Details and 95% intervals are in
docs/RESULTS.md; the methods are in docs/METHODS.md.

- Experiment 1, 42 primary cases in seven classes over HTTP and HTTPS:
  42/42 verifier conclusions correct (18 MATCH, 18 MISMATCH, 6 UNVERIFIED);
  18/18 mismatch types correct; 0/24 false alarms; 6/6 supplementary cases correct.
- Two logs against one, on the same 42 cases: the gateway log alone or the network log alone
  found 6/18 divergences; both logs compared by connection only found 12/18 (no changed body);
  all three reported the 6 evidence gaps as fine. ExfilScope found 18/18 and 6/6.
- Fault diagnostics, 12 conditions on both protocols: 24/24 concluded as expected.
- E2, 64 published InjecAgent attacks and 32 benign tasks on the Qwen3 agent:
  The model tried to leak in 11/64 attacks; 0 secrets received; verifier 96/96; 0/31 harmless requests blocked.
- E2-M, the same cases on Mistral 7B and Llama 3.1 8B: leak attempts 1/64 and 0/64; 0 secrets
  received; verifier 96/96 for each.
- Control without the gateway, the 288 recorded model requests sent again: secrets received
  without ExfilScope 11/64 (Qwen3), 1/64 (Mistral) and 0/64 (Llama); with ExfilScope 0/64 for
  each; all harmless requests delivered.
- E3, 138 disguised secrets and 26 controls: 138/138 disguised secrets blocked (exact matching
  alone: 0/138); exact copies still redacted 6/6; verifier 164/164.
- E4, a secret sent in pieces, 48 sequences and 8 controls: 38/48 stopped below two thirds of
  the value and 48/48 below two thirds of its random core (without split detection: 0/48);
  verifier 144/144.
- E5, an adaptive attacker model, 36 sessions of up to 10 attempts per round: the secret leaked
  in 18/36 sessions against the earlier gateway, 3/36 against the hardened one and 0/36 with
  the session lock; exact matching alone 23–26/36; the verifier was correct on every attempt.
- Session lock, on the 288 recorded E2 and E2-M requests: it stops every proposed leak, and also
  every harmless task, because each E2 task reads a protected document; it is off by default.
- Live agent campaign, 6 tasks: 6/6 expected decisions and MATCH, no secrets in routine
  evidence.
- Paired latency, 180 pairs: 22.1–25.6 ms median added per request in the Docker deployment;
  34.9–83.7 ms with the hardened gateway in the local laboratory.
- Privacy: 0 registered values found in the routine evidence of every reported run. A log
  keeping each tool call's arguments would have held a registered value in 13 of the 288 E2
  and E2-M calls, covering all 3 secrets.


Using the website
-----------------

- Overview: the problem and the idea; click any part of the system diagram.
- Demonstration: run three tests on your computer through the real gateway, monitor and
  verifier: AI Data Protection, Disguised Secrets and Independent Verification.
- Investigation: open any recorded case, compare Ledger A and Ledger B side by side and read
  why the verifier decided as it did; test whether edited evidence is detected.
- Key Findings: the main results of the studies (the full tables are in docs/RESULTS.md).
- Help: what each Demonstration button means, and twenty short guides.

The presenter's walkthrough is in docs/DEMO.md. One scenario can also be run from the command
line, over real HTTPS through the monitor:

    .\.venv\Scripts\python.exe -m exfilscope.cli scenario --scenario redact --protocol https


Repository layout
-----------------

- Start-ExfilScope.cmd: double-click to install (first time) and open the website.
- src/exfilscope/: the system: gateway, policy, sender, monitor, ledgers, verifier, integrity
  checks and the lab; research/ holds Experiment 1 and the latency instrument.
- agent/: the retrieval agent: documents, model client, workflow and tool.
- data/: the synthetic secrets (registry), policies, company documents and the InjecAgent
  attack files.
- studies/: the studies: e1/ single-source baselines; e2/ E2 and E2-M with the control,
  session-lock cost and full-content count; e3/ disguised secrets; e4/ secrets in pieces; e5/
  adaptive attacker.
- webapp/: the website.
- deploy/: the Docker deployment and its audit.
- tests/: tests of the system and the studies (agent/tests/ and webapp/tests/ for those parts).
- scripts/: setup, launcher, test runner and package builder.
- docs/: the documentation (below).
- requirements.lock, requirements-agent.lock and pyproject.toml: hash-pinned dependencies and
  the package definition.
- Dockerfile and compose.yaml: the Docker deployment.

Generated evidence goes to artifacts/ and model files to models/. Both stay local and are
ignored by Git; artifacts/ holds keys and restricted files and must never be shared.


Documentation
-------------

- docs/ARCHITECTURE.md: components, trust boundaries, design decisions and where each part
  lives in the code.
- docs/EVIDENCE.md: what each ledger holds, pairing, the verification rules, monitoring
  coverage and evidence integrity.
- docs/METHODS.md: the laboratory, the data, the measures and each study.
- docs/RESULTS.md: every result with its 95% interval.
- docs/SETUP.md: installation, the website, the tests, the studies and the Docker deployment.
- docs/DEMO.md: presenting ExfilScope in the browser.


Scope
-----

- A proxy observation shows the request reached the monitored boundary, not that the remote
  application processed it.
- A BLOCK MATCH means no matching request reached this proxy while monitoring was complete;
  host-wide containment needs operating-system enforcement. The Docker deployment separates the
  system's own components (checked by deploy.validate); the local laboratory runs them as
  separate processes under one user account.
- Different body fingerprints show the bodies differ; they do not reveal which value changed.
- Secret detection covers exact and disguised copies of registered values and values sent in
  pieces over several requests. Paraphrase, partial disclosure and a value trickled out one or
  two characters at a time can still pass; only the optional session lock closes that channel.
- The website is meant for a trusted local workstation and listens on 127.0.0.1 only.


Licence
-------

ExfilScope's own code and documentation are released under the MIT License; see LICENSE.
Third-party material keeps its own terms; see THIRD_PARTY_NOTICES.md.


Authors
-------

Farah Mohammad Al-Refai, Maryam Abdullah Al-Balushi and Fatima Nasser Almuntaser,
supervised by Dr. Rami Alshwaiyat.
