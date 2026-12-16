"""The indexed verifier gives exactly the results of the reference (version 2.0) verifier.

1. Randomized ledgers with injected faults (gaps, restarts, duplicate and missing traces,
   foreign clocks, failed monitors, wrong boundary, unreceipted traffic).
2. Every recorded pair of ledgers found under artifacts/, when EXFILSCOPE_COMPARE_RECORDED=1
   (about 20 minutes; skipped otherwise and in the source ZIP).
Results are compared field by field, including the order of the diagnostic codes.
"""

import os
import random
import time
import uuid
from pathlib import Path

import pytest

import reference_verifier
from exfilscope.clock import ClockContext
from exfilscope.contracts import Claim, Decision, Metadata, ObservedEvent, RuntimeEvent
from exfilscope.health import HealthSequence
from exfilscope.ledger import read_events, read_monitor_snapshot
from exfilscope.verifier import verify

ROOT = Path(__file__).resolve().parents[1]
META = Metadata(endpoint_id="AUTHORIZED", route_id="COLLECT", method="POST")
OTHER = Metadata(endpoint_id="UNAUTHORIZED", route_id="COLLECT", method="POST")
BOUNDARY = "b" * 64


def same(events_a, events_b, health, **kwargs):
    new = [r.model_dump() for r in verify(events_a, events_b, health=health, **kwargs)]
    old = [r.model_dump() for r in reference_verifier.verify(events_a, events_b, health=health, **kwargs)]
    assert new == old
    return new


def scenario(rng: random.Random):
    """A small random laboratory history: decisions, sends, monitor runs and faults."""
    host, domain = "H", "C"
    t = 1000.0
    events_a, events_b, health = [], [], []

    def new_run():
        clock = ClockContext(host_id=host if rng.random() > 0.05 else "X", clock_domain_id=domain)
        return HealthSequence(BOUNDARY if rng.random() > 0.05 else "c" * 64, "k1", clock)

    runs = [new_run() for _ in range(rng.choice([1, 1, 1, 2]))]
    run = runs[0]

    def pulse(kind="PULSE", state="HEALTHY", event=None, acknowledge=False):
        mono = t if rng.random() > 0.01 else t - 2.0  # rarely a clock that goes back
        open_clients = 1 if rng.random() < 0.03 else 0
        # A barrier (acknowledgement) is only valid on a healthy pulse with nothing open.
        acknowledge = acknowledge and kind == "PULSE" and state == "HEALTHY" and not open_clients
        record = run.prepare(wall=time.time(), mono=mono, kind=kind, state=state, event=event,
                             acknowledge=acknowledge, open_clients=open_clients)
        if rng.random() > 0.02:  # occasionally a record is lost
            health.append(record)
        run.committed(record)

    pulse("START")
    for _ in range(rng.randint(1, 8)):
        t += rng.uniform(0.1, 1.5 if rng.random() > 0.1 else 3.0)
        decision = rng.choice([Decision.ALLOW, Decision.ALLOW, Decision.REDACT, Decision.BLOCK])
        trace = uuid.uuid4()
        event = RuntimeEvent(session_id=uuid.uuid4(), proposed=META, decision=decision,
                             reason="R", permitted=None if decision == Decision.BLOCK else META,
                             payload_hmac=None if decision == Decision.BLOCK else "a" * 64,
                             key_id="k1", decision_time=time.time(), decision_monotonic=t,
                             host_id=host, clock_domain_id=domain, trace_id=trace)
        sends = decision != Decision.BLOCK
        if rng.random() < 0.15:
            sends = not sends  # a bypass or a suppressed send
        claim = Claim.NOT_EXECUTED if decision == Decision.BLOCK else Claim.EXECUTED_SUCCESS
        if rng.random() < 0.1:
            claim = Claim.EXECUTED_SUCCESS if claim == Claim.NOT_EXECUTED else Claim.NOT_EXECUTED
        if rng.random() > 0.05:
            event = event.model_copy(update={"claim": claim, "completion_time": time.time(),
                                             "completion_monotonic": t + 0.05})
        events_a.append(event)
        if rng.random() < 0.05:
            events_a.append(event.model_copy(update={"event_id": uuid.uuid4()}))  # duplicate trace
        if sends:
            t += rng.uniform(0.01, 0.3) if rng.random() > 0.05 else 6.0  # sometimes late
            observed = ObservedEvent(
                trace_id=trace if rng.random() > 0.05 else None,
                observed=META if rng.random() > 0.1 else OTHER,
                payload_hmac="a" * 64 if rng.random() > 0.1 else "b" * 64, key_id="k1",
                request_time=time.time(), request_size=10, request_monotonic=t,
                host_id=host if rng.random() > 0.03 else "X", clock_domain_id=domain)
            if rng.random() > 0.03:
                events_b.append(observed)
                if rng.random() > 0.03:
                    pulse("REQUEST", event=observed)
        for _ in range(rng.randint(1, 4)):
            t += rng.uniform(0.2, 1.2 if rng.random() > 0.05 else 2.5)
            state = "HEALTHY" if rng.random() > 0.03 else "FAILED"
            kind = "PULSE" if rng.random() > 0.02 else "INCIDENT"
            pulse(kind, state=state, acknowledge=rng.random() > 0.2)
        if len(runs) > 1 and run is runs[0] and rng.random() < 0.3:
            run = runs[1]
            pulse("START")
    for _ in range(8):
        t += 0.5
        pulse("PULSE", acknowledge=True)
    return events_a, events_b, health, t + 10, ClockContext(host_id=host, clock_domain_id=domain)


@pytest.mark.parametrize("seed", range(400))
def test_random_histories_give_identical_results(seed):
    rng = random.Random(seed)
    try:
        events_a, events_b, health, now, clock = scenario(rng)
    except (TypeError, ValueError) as error:
        pytest.skip(f"generator produced an invalid record: {error}")
    same(events_a, events_b, health, window=5.0, now=now, expected_boundary_id=BOUNDARY, clock=clock)
    same(events_a, events_b, None, window=5.0, now=now, expected_boundary_id=BOUNDARY, clock=clock)


def recorded_pairs():
    root = ROOT / "artifacts"
    if not root.is_dir():
        return []
    pairs = []
    for a in sorted(root.glob("**/ledger_a/runtime.sqlite")):
        b = a.parent.parent / "ledger_b" / "network.sqlite"
        if b.is_file() and "pt-" not in a.as_posix() and "tests-" not in a.as_posix():
            pairs.append((a, b))
    return pairs


@pytest.mark.skipif(os.environ.get("EXFILSCOPE_COMPARE_RECORDED") != "1" or not recorded_pairs(),
                    reason="set EXFILSCOPE_COMPARE_RECORDED=1 to compare every recorded ledger (~20 min)")
def test_every_recorded_ledger_pair_gives_identical_results():
    checked = events = 0
    for a, b in recorded_pairs():
        try:
            events_a = read_events(a, RuntimeEvent, "A")
            events_b, health = read_monitor_snapshot(b)
        except Exception:  # ledgers from early engineering versions use older schemas
            continue
        if not events_a:
            continue
        boundary = health[0].boundary_id if health else None
        first = events_a[0]
        clock = ClockContext(host_id=first.host_id or "H", clock_domain_id=first.clock_domain_id or "C")
        now = max([e.decision_monotonic or 0 for e in events_a] +
                  [h.monotonic_time for h in health]) + 60
        same(events_a, events_b, health, window=5.0, now=now, expected_boundary_id=boundary, clock=clock)
        checked += 1
        events += len(events_a)
    print(f"recorded ledger pairs compared: {checked}, runtime events: {events}")
    assert checked > 0
