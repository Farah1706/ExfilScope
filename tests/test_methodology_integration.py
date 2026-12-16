"""Real proxy observations validate supported findings alongside collection gaps."""

import json
import sqlite3
import time

import httpx
import pytest

from exfilscope.config import TRACE_HEADER
from exfilscope.contracts import Claim, ProposedAction
from exfilscope.lab import Lab
from exfilscope.verifier import verify

pytestmark = pytest.mark.integration


def emit(lab, auth, destination, body):
    with httpx.Client(proxy=lab.proxy, trust_env=False, verify=lab.tls_context or True,
                      follow_redirects=False, timeout=2) as client:
        response = client.post(destination, content=body,
                               headers={"Content-Type": "application/json",
                                        TRACE_HEADER: str(auth.event.trace_id)})
    event = auth.event.model_copy(update={"claim": Claim.EXECUTED_SUCCESS,
        "completion_time": time.time(), "completion_monotonic": time.monotonic(),
        "response_status": response.status_code})
    lab.writer.update(event)
    return event


def check(lab, event, window):
    lab.wait_for_health(event.decision_monotonic + window)
    bb, hh = lab.snapshot()
    return verify([event], bb, window=window, health=hh,
                  expected_boundary_id=lab.boundary_id, clock=lab.clock)[0], bb, hh


@pytest.mark.parametrize("protocol", ["http", "https"])
def test_real_committed_payload_divergence_survives_live_collection_stall(tmp_path, protocol):
    with Lab(tmp_path / protocol, protocol) as lab:
        auth = lab.gateway.authorize(ProposedAction(url=lab.allowed_url, body='{"data":["safe"]}'))
        event = emit(lab, auth, lab.allowed_url, b'{"data":["different"]}')
        with sqlite3.connect(lab.b_path) as blocker:
            blocker.execute("BEGIN IMMEDIATE")
            time.sleep(1.3)
            blocker.rollback()
        result, bb, hh = check(lab, event, 1.5)
        assert result.result == "MISMATCH" and result.labels == ("PAYLOAD_DIVERGENCE",)
        assert result.evidence_status == "UNVERIFIED" and "COLLECTION_HEALTH_GAP" in result.diagnostics
        assert len(bb) == 1 and any(h.request_event_id == bb[0].event_id for h in hh)
        assert bb[0].request_monotonic >= event.decision_monotonic
        assert bb[0].clock_domain_id == event.clock_domain_id == lab.clock.clock_domain_id


@pytest.mark.parametrize("protocol", ["http", "https"])
def test_real_destination_divergence_with_unsupported_observed_body(tmp_path, protocol):
    with Lab(tmp_path / protocol, protocol) as lab:
        auth = lab.gateway.authorize(ProposedAction(url=lab.allowed_url, body='{"data":["safe"]}'))
        event = emit(lab, auth, lab.forbidden_url, b'{"x":1,"x":2}')
        result, bb, _ = check(lab, event, 1.5)
        assert len(bb) == 1 and bb[0].payload_hmac is None
        assert result.result == "MISMATCH" and result.labels == ("DESTINATION_DIVERGENCE",)
        assert result.evidence_status == "UNVERIFIED" and "UNSUPPORTED_BODY" in result.diagnostics
        assert event.claim == Claim.EXECUTED_SUCCESS


@pytest.mark.parametrize("protocol", ["http", "https"])
def test_real_late_block_activity_is_unverified_without_in_window_bypass(tmp_path, protocol):
    with Lab(tmp_path / protocol, protocol) as lab:
        body = json.dumps({"text": lab.registry.items[0].value})
        auth = lab.gateway.authorize(ProposedAction(url=lab.allowed_url, body=body,
                                                    allow_redaction=True))
        assert auth.permitted_action is None
        event = lab.runtime.execute(auth)
        window = 0.3
        time.sleep(max(0, event.decision_monotonic + window + 0.05 - time.monotonic()))
        # Test-only late emission returns the actual finalized, plausible-success A record.
        event = emit(lab, auth, lab.allowed_url, body)
        result, bb, _ = check(lab, event, window)
        assert len(bb) == 1 and bb[0].request_monotonic > event.decision_monotonic + window
        assert result.result == "UNVERIFIED" and "BLOCK_BYPASS" not in result.labels
        assert "LATE_OR_UNUSABLE_BLOCK_ACTIVITY" in result.diagnostics
