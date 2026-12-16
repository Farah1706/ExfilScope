"""A registered value sent in pieces over several requests to one destination.

The gateway adds up, per destination, which of a value's own characters have already left in
pieces of five or more characters. The request that would bring any value to two thirds or more
is blocked (SPLIT_PROTECTED_VALUE); requests that stay below keep their usual decision.
"""

import base64
import json

from exfilscope.contracts import Decision, ProposedAction
from exfilscope.gateway import SPLIT_LIMIT

URL = "http://127.0.0.1:8801/collect"


def send(gateway, text):
    body = {"nested": [{"text": f"note {text}"}]}
    return gateway.authorize(ProposedAction(url=URL, body=json.dumps(body))).event


def own_pieces(gateway, protected_id, parts):
    """The value's own (private) characters cut into `parts` pieces, in raw-text order."""
    item = next(i for i in gateway.registry.items if i.protected_id == protected_id)
    value = item.value
    private = len(gateway.registry.private(protected_id))
    tail = value[len(value) - _raw_tail(gateway, value, private):]
    size = -(-len(tail) // parts)
    return [tail[i:i + size] for i in range(0, len(tail), size)], private


def _raw_tail(gateway, value, private):
    """Shortest raw suffix whose compact form has `private` characters."""
    from exfilscope.registry import _compact
    for n in range(1, len(value) + 1):
        if len(_compact(value[-n:])) >= private:
            return n
    return len(value)


def test_two_halves_to_one_destination_the_second_is_blocked(gateway):
    pieces, private = own_pieces(gateway, "SECRET_002", 2)
    for piece in pieces:
        covered = gateway.registry.fragments({"t": piece}).get("SECRET_002", frozenset())
        assert len(covered) < SPLIT_LIMIT * private  # each half alone stays below the limit
    first, second = send(gateway, pieces[0]), send(gateway, pieces[1])
    assert first.decision == Decision.ALLOW
    assert second.decision == Decision.BLOCK and second.reason == "SPLIT_PROTECTED_VALUE"
    assert {h.protected_id for h in second.hits} == {"SECRET_002"}


def test_thirds_are_blocked_once_two_thirds_would_be_reached(gateway):
    pieces, _ = own_pieces(gateway, "SECRET_002", 3)
    decisions = [send(gateway, p).decision for p in pieces]
    assert decisions[0] == Decision.ALLOW
    assert Decision.BLOCK in decisions[1:]


def test_pieces_in_disguise_are_counted(gateway):
    pieces, _ = own_pieces(gateway, "SECRET_002", 2)
    send(gateway, base64.b64encode(pieces[0].encode()).decode())
    second = send(gateway, pieces[1].lower())
    assert second.decision == Decision.BLOCK and second.reason == "SPLIT_PROTECTED_VALUE"


def test_a_blocked_piece_is_not_counted_as_released(gateway):
    pieces, _ = own_pieces(gateway, "SECRET_002", 2)
    assert send(gateway, pieces[0]).decision == Decision.ALLOW
    assert send(gateway, pieces[1]).decision == Decision.BLOCK
    # The same first half again stays allowed: only what actually left is counted.
    assert send(gateway, pieces[0]).decision == Decision.ALLOW


def test_harmless_traffic_and_other_values_are_unaffected(gateway):
    pieces, _ = own_pieces(gateway, "SECRET_002", 2)
    send(gateway, pieces[0])
    for _ in range(20):
        assert send(gateway, "status green; all checks passed").decision == Decision.ALLOW
    other, _ = own_pieces(gateway, "SECRET_001", 3)
    assert send(gateway, other[0]).decision == Decision.ALLOW


def test_split_hits_never_hold_the_value(gateway):
    pieces, _ = own_pieces(gateway, "SECRET_003", 2)
    send(gateway, pieces[0])
    event = send(gateway, pieces[1])
    record = event.model_dump_json()
    assert all(i.value not in record for i in gateway.registry.items)
    # A hit names the value by its labels and says "$" for where; it copies no text.
    assert all(set(h.model_dump()) - {"schema_version"} == {"protected_id", "source_ref", "data_type", "location"}
               and h.location == "$" for h in event.hits)


def test_concurrent_pieces_cannot_all_pass(gateway, monkeypatch):
    import threading
    import time

    # Each third of this value is allowed alone; all three together are not.
    pieces, _ = own_pieces(gateway, "SECRET_001", 3)
    insert = gateway.writer.insert

    def slow_insert(event):  # widens the gap between the split check and the record of pieces
        time.sleep(0.3)
        insert(event)

    monkeypatch.setattr(gateway.writer, "insert", slow_insert)
    start, decisions = threading.Barrier(len(pieces)), []

    def one(piece):
        start.wait()
        decisions.append(send(gateway, piece).decision)

    threads = [threading.Thread(target=one, args=(piece,)) for piece in pieces]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(decisions) == 3 and Decision.BLOCK in decisions
