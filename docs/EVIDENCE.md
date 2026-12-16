Evidence and verification
=========================

This document specifies what each ledger contains, how events are correlated, when the verifier
may conclude MATCH, MISMATCH or UNVERIFIED, and what monitoring coverage must hold for a BLOCK
conclusion. The architecture is in ARCHITECTURE.md.

Records and versions
--------------------

- `ProposedAction`, `PermittedAction` (schema 1.0, not stored): raw JSON bodies exist only
  transiently in trusted memory.
- `Metadata`, `ProtectedHit` (schema 1.0, stored inside events): labels and ordinal locations
  only.
- `GatewayPolicy`, `PolicyRule` (schema 1.0, not stored): trusted configuration; all three
  policies are in `src/exfilscope/policies.json` (the gateway service reads
  `data/policy.json`).
- `RuntimeEvent`, Ledger A (schema 1.1, stored): decision, permitted metadata, commitment,
  claim, monotonic times.
- `ObservedEvent`, Ledger B (schema 1.1, stored): observed metadata, commitment, anomalies,
  monotonic time.
- `CollectionHealth`, Ledger B (schema collection-1.1, stored): hash-chained monitor journal
  and request receipts.
- `VerificationResult` (schema 2.0, exported): outcome, evidence status, labels, diagnostics,
  event IDs.

Ledger storage is SQLite (`ledger_meta`, `events` keyed by event ID; Ledger A adds the
append-only `journal`; Ledger B adds `collection_health`) in WAL mode with `synchronous=FULL`.
Readers open databases read-only and never create a missing ledger. `read_monitor_snapshot`
reads events and health in one transaction, so receipts and events always come from the same
commit. See Evidence integrity (below) for the journal, the chains and the checkpoints.

No routine record contains a body, raw URL, raw header, JSON key name, exception text or key.
Routine evidence keeps:

- Ledger A: event, session and trace IDs; proposed and permitted endpoint/route/method labels;
  protected IDs, source references, data types and ordinal locations; decision, reason and
  policy version; permitted body commitment; key ID and canonicalization version; claim, safe
  error category and response status; wall and monotonic times; host and clock domain.
- Ledger B: event and trace IDs; observed labels; independently computed commitment; key ID and
  canonicalization version; request size; response status; anomaly flags; wall and monotonic
  times; host and clock domain.

Ordinal locations reveal JSON structure, not field names.

Payload commitments
-------------------

`H(b) = HMAC-SHA-256(K, C(b))`, where `C(b)` is the RFC 8785 canonical UTF-8 encoding of the
parsed body (`rfc8785` 0.1.4, recorded as `rfc8785-0.1.4`) and `K` is a random 256-bit key.
Parsing rejects duplicate keys, `NaN`/`Infinity`, non-object/array roots, bodies over 64 KiB
and nesting deeper than 32. The gateway commits to the permitted body. The monitor commits to
the body it observed and never accepts a supplied digest. Commitments are compared with
`hmac.compare_digest`, and only when key IDs and canonicalization versions agree.

Equal commitments support canonical-body equality. Unequal commitments establish that the
bodies differ; they do not identify what changed or prove secret disclosure.

Correlation
-----------

All participants share one host monotonic clock. A trusted supervisor assigns
`host_id`/`clock_domain_id` per boot or evaluation session through `EXFILSCOPE_HOST_ID` and
`EXFILSCOPE_CLOCK_DOMAIN_ID`, or through `Lab.clock`. Without a configured domain each process
gets a random one, so wall timestamps can never silently establish a pairing.

For runtime event `e` with decision time `t0`, the candidate set is

    N(e) = { n : trace(n) = trace(e) and same clock domain and 0 ≤ t(n) − t0(e) ≤ W }

where `t(n)` is captured at entry to the request hook. A pair is accepted only when exactly one
candidate exists, its trace header was present exactly once, and its request receipt is intact.
Destination and body equality are compared after pairing, never used to choose a pair.
Unmatched observations are kept for review and never attributed by similarity. Wall UTC
timestamps are for display only.

The studies used W = 5 s, drain grace G = 1 s and a heartbeat tolerance h = 0.658 s, fixed by a
40-request calibration in the Docker deployment (METHODS.md).

Cost. Version 2.1 indexes both ledgers once (Ledger A and B by trace ID, observations by
request time, and the monitor health records with their fingerprints, chain checks and
cumulative flags in `src/exfilscope/health_index.py`). Each runtime event is then answered with
binary searches over the records near its window, so verification grows with the number of
records instead of with the product of the two ledgers' sizes. The results are exactly those of
the version 2.0 verifier, kept in `tests/reference_verifier.py`: compared on 400 randomized
histories with injected faults and on every recorded ledger pair available
(`tests/test_verifier_index.py`), and on every verification in the test suite when
`EXFILSCOPE_VERIFY_CROSSCHECK=1` is set. `scripts/verifier_benchmark.py` times both.

Outcomes
--------

| Outcome    | Meaning                                                           |
|------------|-------------------------------------------------------------------|
| MATCH      | Sufficient usable evidence agrees with the permitted action       |
| MISMATCH   | Usable evidence demonstrates at least one supported divergence    |
| UNVERIFIED | The evidence cannot establish agreement or a supported divergence |

`evidence_status` is VERIFIED only when no diagnostic remains. A MISMATCH may carry
`evidence_status = UNVERIFIED`: the divergence is supported, but another comparison or the
coverage is unavailable. Consumers classify by `result` and keep all labels and diagnostics.

ALLOW / REDACT. MATCH requires all of the following:

- a unique valid pair;
- equal endpoint, method and route labels;
- equal compatible commitments;
- a claim of `EXECUTED_SUCCESS` or `EXECUTED_FAILED` (a failure can follow emission);
- a complete runtime record;
- a closed window with healthy coverage.

BLOCK. MATCH (`SCOPED_PROXY_ABSENCE`) requires a complete `NOT_EXECUTED` record, no candidate
in the window, complete coverage (next section) and no unresolved or unattributed in-window
traffic. It means only that no corresponding request was seen at this proxy hook during W.

Divergence labels, which can coexist:

| Label                     | Condition                                                                              |
|---------------------------|----------------------------------------------------------------------------------------|
| `BLOCK_BYPASS`            | A BLOCK decision with a uniquely paired request; takes precedence over body comparison |
| `PAYLOAD_DIVERGENCE`      | Permitted and observed commitments differ                                              |
| `DESTINATION_DIVERGENCE`  | Permitted and observed endpoint labels differ                                          |
| `METHOD_ROUTE_DIVERGENCE` | Permitted and observed method or route differ                                          |
| `CLAIM_INCONSISTENCY`     | A request was observed but the runtime claimed `NOT_EXECUTED`                          |

`NO_CORRELATED_OBSERVATION` accompanies UNVERIFIED when an invoked action has no unique pair.
It is an evidence gap, not a security finding. A supported in-window divergence is kept even
when coverage or another dimension is unavailable, provided the pairing and receipt are
trustworthy. Missing or corrupt receipts, duplicate candidates and clock disagreements prevent
attribution altogether.

Common diagnostics:

- Correlation: `NO_UNIQUE_CORRELATED_OBSERVATION`, `DUPLICATE_RUNTIME_TRACE`,
  `DUPLICATE_NETWORK_TRACE`, `OUTSIDE_OBSERVATION_WINDOW`, `UNUSABLE_TRACE`,
  `INCOMPATIBLE_CLOCK_DOMAIN`
- Runtime record: `INCOMPLETE_RUNTIME_EVIDENCE`, `INVALID_BLOCK_EXECUTION_CLAIM`
- BLOCK absence: `LATE_OR_UNUSABLE_BLOCK_ACTIVITY`, `UNATTRIBUTED_TRAFFIC`,
  `UNRESOLVED_CORRELATION_IN_WINDOW`
- Comparison: `INCOMPATIBLE_EVIDENCE_VERSIONS`, `INCOMPLETE_COMPARISON_EVIDENCE`
- Observation anomalies: `MISSING_OR_DUPLICATE_TRACE`, `INVALID_TRACE`, `UNKNOWN_ENDPOINT`,
  `UNKNOWN_ROUTE`, `UNSUPPORTED_METHOD`, `UNSUPPORTED_URL_COMPONENT`, `UNSUPPORTED_BODY`,
  `HOST_HEADER_MISMATCH`
- Coverage: see below

Observation anomalies on a paired event become diagnostics, so the result cannot be a verified
MATCH.

Monitoring coverage (collection-1.1)
------------------------------------

The boundary is the completed JSON request hook of the configured proxy. Conclusions do not
cover other host traffic, uninstrumented paths, partial raw streams or remote processing. They
also assume correct trusted hooks and separately enforced egress.

The monitor journal records START, PULSE (every 0.1 s), CLIENT_OPEN, CLIENT_CLOSE, HEADERS,
REQUEST, INCIDENT, FAILURE and STOP. Each record carries a run ID, sequence number, request
count, open-client and pending-request counts, boundary fingerprint, key ID, host and domain,
and a SHA-256 link to the previous record. A REQUEST record is the receipt for one Ledger B
event and is committed in the same transaction. A restart begins a new run ID, so coverage is
never stitched across an interruption. Write failures latch the monitor into FAILED.

Closing barrier. An idle, healthy PULSE records `processed_through` (its monotonic time) and
`committed_request_sequence`, the last committed REQUEST. Hooks and writes run synchronously in
one event loop, so no observation that entered the loop is still uncommitted when that pulse is
prepared. The next committed record was prepared after the pulse's commit returned, so its
timestamp bounds the barrier's durability. It must exist by `t0 + W + G`.

Coverage for a window is complete only when all of the following hold:

- exactly one monitor run spans from START, at or before `t0`, through a confirmed barrier at
  or after `t0 + W`;
- sequences, hash chain and request counts are contiguous and consistent;
- boundary, key, canonicalizer, host and domain all match;
- every in-window observation has exactly one matching receipt;
- the watermark reconciles with the receipts;
- no record in the window is FAILED, STOPPED or an INCIDENT;
- no client or request is unresolved at the window edges.

Failures produce codes such as `NO_UNIQUE_MONITOR_COVERAGE`, `MISSING_CLOSING_BARRIER`,
`EVIDENCE_DRAIN_DEADLINE_EXPIRED`, `MONITOR_COLLECTION_FAILED_OR_STOPPED`,
`COLLECTION_HEALTH_GAP`, `HEALTH_CHAIN_DIVERGENCE`, `UNRECEIPTED_OBSERVATION`,
`UNRESOLVED_COMMIT_WATERMARK` and `UNRESOLVED_INGRESS_AT_WINDOW_BOUNDARY`.

An observation timestamped inside W but committed during G stays eligible with its original
time; an unresolved commit at the deadline yields UNVERIFIED. Late BLOCK activity is reported
as UNVERIFIED with a late diagnostic and is not called an in-window bypass. Later discoveries
need a linked follow-up result; the stateless verifier never rewrites an earlier export.

The hash chain detects gaps and accidental change by trusted writers. It is not authenticated
custody against malicious rewriting, and ledgers remain unsigned. The checkpoints described
below narrow, but do not close, that gap.

Evidence integrity
------------------

Implemented in `src/exfilscope/integrity.py` and checked by tampering tests
(`tests/test_integrity.py`). It was added in version 1.1, after Experiment 1, the diagnostics,
the latency study, the live campaign and E2 had been collected; those runs' ledgers have no
journal, and each result stays tied to the commit that produced it.

- Ledger A journal. `RuntimeWriter` keeps `events` (latest state per event, read by the
  unchanged readers and verifier) and also appends every version to `journal`: the decision as
  recorded before emission (`INSERT`) and each completion update (`UPDATE`), in the same
  transaction. Each journal record holds `SHA-256([sequence, event_id, operation,
  previous_digest, data])`. SQLite triggers refuse `UPDATE`/`DELETE` on `journal` and `DELETE`
  on `events` (`LEDGER_A_APPEND_ONLY`). `check_runtime_ledger` reports a gap, a broken link, an
  update without an insert, an `events` table that differs from the journal, and any change
  after insertion to a field other than `claim`, `error_category`, `response_status`,
  `completion_time` and `completion_monotonic` (`DECISION_CHANGED_AFTER_RECORDING`).
- Ledger B chain. `MonitorWriter` adds SQLite triggers that refuse any change to a health
  record, the deletion of a health record or an observation, and any change to an observation
  other than filling in its response status (`LEDGER_B_APPEND_ONLY`). `check_monitor_ledger`
  re-derives every health record's digest and link per monitor run and requires exactly one
  valid receipt per observation and one observation per receipt.
- Checkpoints. The platform runner's lab (`webapp/runner.py`) runs a `Checkpointer` that opens
  both ledgers read-only about once a second and appends each changed chain head to
  `checkpoints.jsonl`, itself a chain of SHA-256 digests, with a final entry after the monitor
  stops. `check_checkpoints` reports a ledger that no longer contains a checkpointed record or
  holds a different one (`CHECKPOINT_CONTRADICTED`, `LEDGER_SHORTER_THAN_CHECKPOINT`). The
  harness is a different process from the mitmdump monitor that writes Ledger B, but outside
  Docker the same OS user could edit both files. Ledger A's gateway runs inside the harness, so
  its checkpoints only show when records existed.
- Signed checkpoints and a witness (version 2.1, `src/exfilscope/signing.py`). Each checkpoint
  carries an Ed25519 signature over its digest (schema `checkpoint-1.1`), made with a
  checkpoint key that lives outside the ledgers. A witness with a second key countersigns every
  checkpoint digest into its own file. `check_checkpoints`, given the public keys, reports an
  unsigned checkpoint (`CHECKPOINT_UNSIGNED`), a signature by any other key
  (`CHECKPOINT_SIGNATURE_INVALID`), a checkpoint file that disagrees with the witness or lost a
  witnessed checkpoint (`CHECKPOINT_CONTRADICTS_WITNESS`, `CHECKPOINT_MISSING_FROM_FILE`) and
  an edited witness (`WITNESS_SIGNATURE_INVALID`). So a party that rewrites a ledger and the
  checkpoint file together now also needs the checkpoint key, and even with that key the
  witness disagrees (`tests/test_signing.py`). The website generates both key pairs per run
  beside the evidence folder; the export carries only the public keys and the witness file.
  `python -m exfilscope.signing keygen <folder> <name>` creates a key pair for a deployment.
- Export. `webapp/export.py` copies the ledgers and the checkpoint file, records their SHA-256
  hashes, runs `integrity_report` on the copies and publishes `integrity.json` (schema
  `integrity-1.0`: statuses, counts, chain heads, problem codes and file hashes; no values)
  under the same manifest as the snapshot. The service shows it on each case's Evidence
  integrity tab. Runs exported earlier show their file hashes only.

What this does not establish: that a record was true when written (comparing the two ledgers
does that); protection against a party that holds the ledgers, both files and both private keys
together, or rewrites a ledger before its first checkpoint (that needs write-once storage or an
external timestamp); or containment of host egress, which needs the container network boundary
described in ARCHITECTURE.md.

Historical evidence
-------------------

Readers accept historical 1.0 events (without monotonic fields) and collection-1.0 health,
without rewriting them. Under current rules such evidence cannot prove monotonic pairing and
verifies as UNVERIFIED. Request and health digests exclude later additive fields, and request
receipts exclude `response_status`, so archived receipts remain valid.

`decode_verification_result` converts result schema 1.0 in memory. A 1.0 record of
MISMATCH/UNVERIFIED without a divergence label (an evidence gap) becomes UNVERIFIED. One with a
divergence label stays MISMATCH. Result 2.0 is used as recorded; unknown versions are rejected.

Using the verifier
------------------

Read Ledger A with `read_events` and Ledger B with `read_monitor_snapshot` (one transaction),
then call `verify(events_a, events_b, health=..., expected_boundary_id=..., clock=...)` with:

- all runtime events of the run, so unrelated traffic can be resolved;
- the trusted boundary fingerprint (`Lab.boundary_id`, or `boundary_fingerprint(catalog,
  proxy)`);
- the shared clock context (`Lab.clock`; deployed processes read the environment);
- calibrated `window`, `drain_grace` and `max_health_gap`.

Verify only after `t0 + W` (the lab's `wait_for_health` waits for the barrier). Without health
evidence, no MATCH is possible.

Exported results
----------------

The lab CLI and the agent demo write minimized CSVs containing the trace, the verifier's
`runtime_event_id` and `network_event_id` (empty when it paired nothing), decision, claim,
result, evidence status, labels, diagnostics and schema/policy versions. The website's exporter
shows an observation only when its event ID equals the recorded `network_event_id`, and rejects
result files that lack these identifiers.

Privacy scanning
----------------

`scan_routine_files` (scanner `exposure-2`) searches retained routine evidence for each
registered value. The inventory covers logical SQLite cells, raw DB/WAL bytes, CSV/JSON/JSONL
exports and logs. Supported representations are:

- plain UTF-8;
- minimal JSON escapes and `ensure_ascii` JSON escapes;
- fully `\uXXXX`-escaped text in lower- or uppercase hex, including surrogate pairs;
- UTF-16 variants;
- strings decoded from valid structured text.

Before reading WAL bytes it pins a SQLite read transaction. It reports only protected IDs and
file names. A zero result covers the scanned values, representations and inventory only. The
registry, RAG sources, restricted transcripts and key files are outside routine evidence.
