import pytest

from deploy.demo import requests


class FakeStack:
    def __init__(self):
        self.calls = []
        self.events = 0

    def _event(self, decision):
        self.events += 1
        return {"event_id": f"e{self.events}", "trace_id": f"t{self.events}",
                "decision": decision, "decision_monotonic": 1.0}

    def rpc(self, service, operation, data=None):
        self.calls.append((service, operation, data))
        if operation == "api":
            body, url = data["body"], data["url"]
            decision = "BLOCK" if "8001" in url else "REDACT" if "SECRET" in body else "ALLOW"
            return {"event": self._event(decision)}
        if operation == "authorize":
            return self._event("ALLOW")
        return {}

    def snapshot(self, end):
        rows = [{"runtime_event_id": f"e{n}", "result": "MATCH", "labels": []} for n in (1, 2, 3)]
        rows.append({"runtime_event_id": "e4", "result": "MISMATCH", "labels": ["PAYLOAD_DIVERGENCE"]})
        return {"results": rows}


def test_demo_sends_four_requests_and_reports_only_decisions_and_verdicts():
    stack = FakeStack()
    rows = list(requests(stack, "https", "SECRET-VALUE"))
    assert [r[1:] for r in rows] == [("ALLOW", "MATCH", "-"), ("REDACT", "MATCH", "-"),
                                     ("BLOCK", "MATCH", "-"),
                                     ("ALLOW", "MISMATCH", "PAYLOAD_DIVERGENCE")]
    assert not any("SECRET-VALUE" in str(r) for r in rows)
    assert ("runtime", "inject", {"trace_id": "t4", "alter": True}) in stack.calls


@pytest.mark.integration
def test_lab_demo_runs_all_seven_cases_and_the_evidence_checks(tmp_path, capsys):
    from exfilscope.demo import main

    assert main(["--protocol", "http", "--output", str(tmp_path)], pause=lambda _: None) == 0
    printed = capsys.readouterr().out
    assert "7 of 7 cases as expected; evidence checks passed." in printed
    assert "refused (LEDGER_A_APPEND_ONLY)" in printed
    assert "FAILED ['EVENTS_DIFFER_FROM_JOURNAL']" in printed
