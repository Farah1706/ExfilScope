"""Time the indexed verifier against the version 2.0 verifier on growing synthetic ledgers.

    python scripts/verifier_benchmark.py [sizes...]      # default: 100 200 400 800 1600

Each size n is a healthy history of n ALLOW decisions, n observed requests and about 3n
monitor health records. Both verifiers get identical input; the script checks that their
results are equal and prints the time each took. Synthetic, in memory, no network.
"""

import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

import reference_verifier  # noqa: E402
from exfilscope.clock import ClockContext  # noqa: E402
from exfilscope.contracts import Claim, Decision, Metadata, ObservedEvent, RuntimeEvent  # noqa: E402
from exfilscope.health import HealthSequence  # noqa: E402
from exfilscope.verifier import verify  # noqa: E402

META = Metadata(endpoint_id="AUTHORIZED", route_id="COLLECT", method="POST")
CLOCK = ClockContext(host_id="H", clock_domain_id="C")


def history(n: int):
    run = HealthSequence("b" * 64, "k1", CLOCK)
    events_a, events_b, health, t = [], [], [], 1000.0

    def pulse(kind="PULSE", event=None, acknowledge=False):
        record = run.prepare(wall=time.time(), mono=t, kind=kind, state="HEALTHY", event=event,
                             acknowledge=acknowledge)
        health.append(record)
        run.committed(record)

    pulse("START")
    for _ in range(n):
        t += 0.4
        trace = uuid.uuid4()
        events_a.append(RuntimeEvent(
            session_id=uuid.uuid4(), proposed=META, decision=Decision.ALLOW, reason="R",
            permitted=META, payload_hmac="a" * 64, key_id="k1", decision_time=time.time(),
            decision_monotonic=t, host_id="H", clock_domain_id="C", trace_id=trace,
            claim=Claim.EXECUTED_SUCCESS, completion_time=time.time(), completion_monotonic=t + 0.05))
        t += 0.05
        observed = ObservedEvent(trace_id=trace, observed=META, payload_hmac="a" * 64, key_id="k1",
                                 request_time=time.time(), request_size=10, request_monotonic=t,
                                 host_id="H", clock_domain_id="C")
        events_b.append(observed)
        pulse("REQUEST", event=observed)
        t += 0.3
        pulse(acknowledge=True)
    for _ in range(30):
        t += 0.4
        pulse(acknowledge=True)
    return events_a, events_b, health, t + 10


def timed(function, *args, **kwargs):
    start = time.perf_counter()
    result = function(*args, **kwargs)
    return time.perf_counter() - start, [r.model_dump() for r in result]


def main(sizes):
    print("events  health_records  version_2.0_s  indexed_s  speed-up  identical")
    for n in sizes:
        a, b, health, now = history(n)
        kwargs = dict(window=5.0, now=now, health=health, expected_boundary_id="b" * 64, clock=CLOCK)
        old_s, old = timed(reference_verifier.verify, a, b, **kwargs)
        new_s, new = timed(verify, a, b, **kwargs)
        print(f"{n:6d}  {len(health):14d}  {old_s:13.2f}  {new_s:9.3f}  {old_s / new_s:7.0f}x  {old == new}")


if __name__ == "__main__":
    main([int(x) for x in sys.argv[1:]] or [100, 200, 400, 800, 1600])
