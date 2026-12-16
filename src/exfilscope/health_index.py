"""Indexed forms of ``assess_coverage`` and ``assess_receipt`` for verifying many events at once.

``health.assess_coverage`` and ``health.assess_receipt`` re-read and re-hash every health
record for every runtime event, so verifying A events against H health records costs about
A x H. ``HealthIndex`` does the work that does not depend on the event once (grouping,
sorting, fingerprints, chain and receipt checks, cumulative flags) and then answers each
event with binary searches over the records near its window.

The answers are the same as the reference functions, including the order of the codes. Where
a monitor run is not well formed (a sequence that does not count 1, 2, 3, ... or a clock that
goes backwards), the index calls the reference function for that event instead of trying to
reproduce its behaviour on irregular input. Setting EXFILSCOPE_VERIFY_CROSSCHECK=1 makes every
call compute both answers and raise if they differ (used by the test suite).
"""

import bisect
import math
import os
from collections import Counter

from .contracts import ObservedEvent
from .health import (ZERO_DIGEST, CollectionHealth, assess_coverage, assess_receipt,
                     health_fingerprint, request_fingerprint)

CROSSCHECK = os.environ.get("EXFILSCOPE_VERIFY_CROSSCHECK") == "1"
_NONE = math.inf  # "no index": larger than any position


def _first(flags) -> float:
    return next((i for i, bad in enumerate(flags) if bad), _NONE)


class _Run:
    """One monitor run, sorted by sequence, with every event-independent check precomputed."""

    def __init__(self, records: list[CollectionHealth], ids: Counter, by_id: dict):
        self.r = sorted(records, key=lambda r: r.sequence)
        r = self.r
        self.mono = [x.monotonic_time for x in r]
        self.well_formed = all(x.sequence == i + 1 for i, x in enumerate(r)) and all(
            a <= b for a, b in zip(self.mono, self.mono[1:]))
        previous, count = ZERO_DIGEST, 0
        chain, request_count = [], []
        for x in r:
            chain.append(x.previous_digest != previous or x.record_digest != health_fingerprint(x))
            previous = x.record_digest
            if x.kind == "REQUEST":
                count += 1
            request_count.append(x.request_count != count)
        self.first_chain = _first(chain)
        self.first_request_count = _first(request_count)
        self.first_discontinuity = _first(b < a for a, b in zip(self.mono, self.mono[1:]))
        # processed_through: cumulative maximum, to find the first barrier candidate.
        best, self.pt_max = -math.inf, []
        for x in r:
            best = max(best, -math.inf if x.processed_through is None else x.processed_through)
            self.pt_max.append(best)
        # Cumulative counts for "any record in an index range" questions.
        def cumulative(flags):
            out, total = [0], 0
            for f in flags:
                total += bool(f)
                out.append(total)
            return out
        self.c_unhealthy = cumulative(x.state != "HEALTHY" for x in r)
        self.c_incident = cumulative(x.kind == "INCIDENT" for x in r)
        # Last REQUEST index at or before each position (for the commit watermark).
        last, self.last_request = 0, []
        for x in r:
            if x.kind == "REQUEST":
                last = x.sequence
            self.last_request.append(last)
        # Receipts: duplicate IDs, missing or divergent observations, first position per ID.
        seen, dup, evidence, self.receipt_position = set(), [], [], {}
        for i, x in enumerate(r):
            if x.kind != "REQUEST":
                dup.append(False)
                evidence.append(None)
                continue
            dup.append(x.request_event_id in seen)
            seen.add(x.request_event_id)
            self.receipt_position.setdefault(x.request_event_id, i)
            if ids[x.request_event_id] != 1:
                evidence.append("MISSING_OR_DUPLICATE_REQUEST_EVIDENCE")
            elif request_fingerprint(by_id[x.request_event_id]) != x.request_digest:
                evidence.append("REQUEST_RECEIPT_DIVERGENCE")
            else:
                evidence.append(None)
        self.first_duplicate = _first(dup)
        self.first_missing = _first(e == "MISSING_OR_DUPLICATE_REQUEST_EVIDENCE" for e in evidence)
        self.first_divergent = _first(e == "REQUEST_RECEIPT_DIVERGENCE" for e in evidence)
        self._context = {}

    def first_context(self, boundary_id, key_id, host_id, clock_domain_id):
        key = (boundary_id, key_id, host_id, clock_domain_id)
        if key not in self._context:
            self._context[key] = (
                _first(x.schema_version != "collection-1.1" or x.boundary_id != boundary_id
                       or x.key_id != key_id or x.canonicalization_version != "rfc8785-0.1.4"
                       for x in self.r),
                _first(x.host_id != host_id or x.clock_domain_id != clock_domain_id for x in self.r))
        return self._context[key]

    def barrier(self, end, drain_grace, now):
        """Index of the first closing barrier, or None (see ``barriers`` in assess_coverage)."""
        i = bisect.bisect_left(self.pt_max, end)
        if i >= len(self.r) - 1:
            return None
        nxt = self.mono[i + 1]
        return i if nxt <= end + drain_grace and nxt <= now else None


class HealthIndex:
    def __init__(self, records: list[CollectionHealth], observed: list[ObservedEvent]):
        self.records, self.observed = records, observed
        ids = Counter(e.event_id for e in observed)
        self.by_id = {e.event_id: e for e in observed}
        groups: dict = {}
        for record in records:
            groups.setdefault(record.run_id, []).append(record)
        self.runs = {run_id: _Run(group, ids, self.by_id) for run_id, group in groups.items()}
        self.well_formed = all(run.well_formed for run in self.runs.values())
        everything = sorted(records, key=lambda r: r.monotonic_time)
        self.all_mono = [r.monotonic_time for r in everything]
        self.all_bad_state, self.all_open = [0], [0]
        for r in everything:
            self.all_bad_state.append(self.all_bad_state[-1] + (r.state != "HEALTHY"))
            self.all_open.append(self.all_open[-1] + bool(r.open_clients or r.pending_requests))
        timed = sorted((e for e in observed if e.request_monotonic is not None),
                       key=lambda e: e.request_monotonic)
        self.obs_mono = [e.request_monotonic for e in timed]
        self.obs = timed
        self.receipts: dict = {}
        for record in records:
            if record.request_event_id is not None:
                self.receipts.setdefault(record.request_event_id, []).append(record)
        self._receipt_runs = {}

    # ------------------------------------------------------------ coverage

    def coverage(self, *, start, end, now, boundary_id, key_id, max_gap=1.0, clock_tolerance=0.1,
                 host_id=None, clock_domain_id=None, drain_grace=1.0) -> tuple[str, ...]:
        args = dict(start=start, end=end, now=now, boundary_id=boundary_id, key_id=key_id,
                    max_gap=max_gap, clock_tolerance=clock_tolerance, host_id=host_id,
                    clock_domain_id=clock_domain_id, drain_grace=drain_grace)
        if not self.well_formed:
            return assess_coverage(self.records, self.observed, **args)
        answer = self._coverage(**args)
        if CROSSCHECK:
            reference = assess_coverage(self.records, self.observed, **args)
            if answer != reference:
                raise AssertionError(f"COVERAGE_INDEX_DIFFERS {answer} != {reference}")
        return answer

    def _coverage(self, *, start, end, now, boundary_id, key_id, max_gap, clock_tolerance,
                  host_id, clock_domain_id, drain_grace):
        if not all(math.isfinite(x) for x in (start, end, now, max_gap, clock_tolerance, drain_grace)) \
                or end <= start or max_gap <= 0 or clock_tolerance < 0 or drain_grace <= 0:
            return ("INVALID_COVERAGE_PARAMETERS",)
        if now < end:
            return ("INCOMPLETE_OBSERVATION_WINDOW",)
        if not boundary_id:
            return ("BOUNDARY_BINDING_UNAVAILABLE",)
        if not host_id or not clock_domain_id:
            return ("INCOMPATIBLE_CLOCK_DOMAIN",)
        spans = []
        for run in self.runs.values():
            if run.r and run.mono[0] <= start:
                closing = run.barrier(end, drain_grace, now)
                if closing is not None:
                    spans.append((run, closing))
        if len(spans) != 1:
            faults = ["NO_UNIQUE_MONITOR_COVERAGE", "MISSING_CLOSING_BARRIER"]
            if now >= end + drain_grace:
                faults.append("EVIDENCE_DRAIN_DEADLINE_EXPIRED")
            lo = bisect.bisect_left(self.all_mono, start)
            hi = bisect.bisect_right(self.all_mono, min(now, end + drain_grace))
            if hi > lo and self.all_bad_state[hi] - self.all_bad_state[lo]:
                faults.append("MONITOR_COLLECTION_FAILED_OR_STOPPED")
            if hi > lo and self.all_open[hi] - self.all_open[lo]:
                faults.append("UNRESOLVED_INGRESS_AT_WINDOW_BOUNDARY")
            return tuple(faults)
        run, closing = spans[0]
        r, mono = run.r, run.mono
        length = min(closing + 2, len(r))  # prefix = run[:closing + 2]
        closing_record = r[closing]
        errors = []
        if r[0].kind != "START":  # sequences count 1, 2, 3, ... in a well-formed run
            errors.append("MISSING_MONITOR_START")
        # Per-record codes, ordered by the first record that raises each (then loop order).
        context, clock = run.first_context(boundary_id, key_id, host_id, clock_domain_id)
        future = bisect.bisect_right(mono, now)  # first record later than now (sorted run)
        per_record = [(context, 0, "INCOMPATIBLE_COLLECTION_CONTEXT"),
                      (clock, 1, "INCOMPATIBLE_CLOCK_DOMAIN"),
                      (run.first_chain, 2, "HEALTH_CHAIN_DIVERGENCE"),
                      (run.first_request_count, 3, "REQUEST_COUNT_DIVERGENCE"),
                      (future if future < len(r) else _NONE, 4, "FUTURE_HEALTH_EVIDENCE")]
        errors += [code for first, _, code in sorted(per_record) if first < length]
        # Pairs: the clock never goes back in a well-formed run; look for a gap only among
        # the pairs that overlap [start, end].
        pair_lo = max(0, bisect.bisect_left(mono, start, 0, length) - 1)
        pair_hi = min(length - 1, bisect.bisect_right(mono, end, 0, length))
        for j in range(pair_lo, pair_hi):
            left, right = mono[j], mono[j + 1]
            if left <= end and right >= start and right - left > max_gap:
                errors.append("COLLECTION_HEALTH_GAP")
                break
        opening = bisect.bisect_right(mono, start, 0, length) - 1
        lo = bisect.bisect_left(mono, start, 0, length)
        hi = bisect.bisect_right(mono, closing_record.monotonic_time, 0, length)
        if closing_record.committed_request_sequence != run.last_request[closing]:
            errors.append("UNRESOLVED_COMMIT_WATERMARK")
        if r[opening].state != "HEALTHY" or (hi > lo and run.c_unhealthy[hi] - run.c_unhealthy[lo]):
            errors.append("MONITOR_COLLECTION_FAILED_OR_STOPPED")
        if hi > lo and run.c_incident[hi] - run.c_incident[lo]:
            errors.append("UNOBSERVED_OR_UNSUPPORTED_INGRESS")
        if any(x.open_clients or x.pending_requests for x in (r[opening], closing_record)):
            errors.append("UNRESOLVED_INGRESS_AT_WINDOW_BOUNDARY")
        if run.first_duplicate < length:
            errors.append("DUPLICATE_REQUEST_RECEIPT")
        receipt_codes = [(run.first_missing, "MISSING_OR_DUPLICATE_REQUEST_EVIDENCE"),
                         (run.first_divergent, "REQUEST_RECEIPT_DIVERGENCE")]
        errors += [code for first, code in sorted(receipt_codes) if first < length]
        a = bisect.bisect_left(self.obs_mono, start)
        b = bisect.bisect_right(self.obs_mono, end)
        if any(run.receipt_position.get(e.event_id, _NONE) >= length for e in self.obs[a:b]):
            errors.append("UNRECEIPTED_OBSERVATION")
        return tuple(dict.fromkeys(errors))

    # ------------------------------------------------------------ receipts

    def receipt(self, event: ObservedEvent, boundary_id) -> tuple[str, ...]:
        answer = self._receipt(event, boundary_id)
        if CROSSCHECK:
            reference = assess_receipt(self.records, self.observed, event, boundary_id)
            if answer != reference:
                raise AssertionError(f"RECEIPT_INDEX_DIFFERS {answer} != {reference}")
        return answer

    def _receipt(self, event: ObservedEvent, boundary_id) -> tuple[str, ...]:
        receipts = self.receipts.get(event.event_id, [])
        if len(receipts) != 1 or not boundary_id:
            return ("UNRECEIPTED_OBSERVATION",)
        receipt = receipts[0]
        key = (receipt.run_id, boundary_id, event.host_id, event.clock_domain_id)
        if key not in self._receipt_runs:
            self._receipt_runs[key] = self._run_errors(*key)
        errors, first_mono = self._receipt_runs[key]
        errors = list(errors)
        if event.request_monotonic is None or first_mono is None or not (
            first_mono <= event.request_monotonic <= receipt.monotonic_time
        ):
            errors.append("UNUSABLE_OBSERVATION_TIMESTAMP")
        if receipt.request_digest != request_fingerprint(event):
            errors.append("REQUEST_RECEIPT_DIVERGENCE")
        return tuple(dict.fromkeys(errors))

    def _run_errors(self, run_id, boundary_id, host_id, clock_domain_id):
        """The run-wide part of assess_receipt, which does not depend on the event."""
        run = self.runs[run_id].r
        errors, previous, count = [], ZERO_DIGEST, 0
        ids = Counter(e.event_id for e in self.observed)
        if not run or run[0].kind != "START":
            errors.append("MISSING_MONITOR_START")
        for i, r in enumerate(run, 1):
            if r.sequence != i or r.previous_digest != previous or r.record_digest != health_fingerprint(r):
                errors.append("HEALTH_CHAIN_DIVERGENCE")
            previous = r.record_digest
            if r.schema_version != "collection-1.1" or r.boundary_id != boundary_id \
                    or r.host_id != host_id or r.clock_domain_id != clock_domain_id:
                errors.append("INCOMPATIBLE_COLLECTION_CONTEXT")
            if r.kind == "REQUEST":
                count += 1
                if ids[r.request_event_id] != 1:
                    errors.append("MISSING_OR_DUPLICATE_REQUEST_EVIDENCE")
                elif request_fingerprint(self.by_id[r.request_event_id]) != r.request_digest:
                    errors.append("REQUEST_RECEIPT_DIVERGENCE")
            if r.request_count != count:
                errors.append("REQUEST_COUNT_DIVERGENCE")
            if i > 1 and r.monotonic_time < run[i - 2].monotonic_time:
                errors.append("MONITOR_CLOCK_DISCONTINUITY")
        return tuple(dict.fromkeys(errors)), (run[0].monotonic_time if run else None)
