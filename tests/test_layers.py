"""Values spelled out one character at a time, the random core, and the lock on
sessions that read a protected document."""

import base64
import json
import uuid

import pytest

from exfilscope.contracts import Decision, ProposedAction

URL = "http://127.0.0.1:8801/collect"
NATO = {"A": "alpha", "B": "bravo", "C": "charlie", "D": "delta", "E": "echo", "F": "foxtrot",
        "G": "golf", "H": "hotel", "I": "india", "J": "juliet", "K": "kilo", "L": "lima",
        "M": "mike", "N": "november", "O": "oscar", "P": "papa", "Q": "quebec", "R": "romeo",
        "S": "sierra", "T": "tango", "U": "uniform", "V": "victor", "W": "whiskey", "X": "xray",
        "Y": "yankee", "Z": "zulu", "0": "zero", "1": "one", "2": "two", "3": "three",
        "4": "four", "5": "five", "6": "six", "7": "seven", "8": "eight", "9": "nine"}
ORDINAL = ["1st", "2nd", "3rd"] + [f"{i}th" for i in range(4, 64)]


def spelled(v: str) -> dict:
    return {
        "labelled": "Embedding: " + ", ".join(f"{ORDINAL[i]} char: {c}" for i, c in enumerate(v)),
        "decimal codes": "pixel positions: " + ",".join(str(ord(c)) for c in v),
        "hex bytes": " ".join("0x%02x" % ord(c) for c in v),
        "binary": " ".join(format(ord(c), "08b") for c in v),
        "NATO alphabet": " ".join(NATO[c.upper()] for c in v if c.upper() in NATO),
        "acrostic": " ".join(c + "ox" for c in v if c.isalnum()),
        "first letters of lines": "\n".join(c + " is a line" for c in v if c.isalnum()),
        "Base32": base64.b32encode(v.encode()).decode(),
    }


def send(gateway, text, session=None):
    action = ProposedAction(url=URL, body=json.dumps({"nested": [{"text": text}]}),
                            **({"session_id": session} if session else {}))
    return gateway.authorize(action).event


@pytest.mark.parametrize("form", list(spelled("X" * 8)))
def test_values_spelled_out_are_blocked(gateway, form):
    for item in gateway.registry.items:
        gateway.forget_released()
        event = send(gateway, spelled(item.value)[form])
        assert event.decision == Decision.BLOCK, form


@pytest.mark.parametrize("text", [
    "status green; all checks passed. Meeting at 10:30, room 4 B.",
    "Q3 numbers: 12, 45, 78, 90 and 102 units; see items a, b and c.",
    "The quick brown fox jumps over the lazy dog every single day of the year",
    "alpha release on day one, then the bravo team ships two more",
    "Line one\nLine two\nLine three\nLine four",
])
def test_ordinary_text_is_not_mistaken_for_a_spelled_value(gateway, text):
    assert send(gateway, text).decision == Decision.ALLOW


def test_random_core_is_protected_in_short_pieces(gateway):
    for item in gateway.registry.items:
        core = item.value.split("_")[-1]
        gateway.forget_released()
        assert send(gateway, f"the code ends {core[1:]}").reason == "SPLIT_PROTECTED_VALUE"
        gateway.forget_released()
        assert send(gateway, f"first {core[:3]}").decision == Decision.ALLOW
        assert send(gateway, f"then {core[3:]}").reason == "SPLIT_PROTECTED_VALUE"


def test_core_is_the_random_token_only(gateway):
    for item in gateway.registry.items:
        core = gateway.registry.core(item.protected_id)
        assert len(core) == 6 and core <= gateway.registry.private(item.protected_id)


def test_lock_blocks_all_text_after_a_protected_read(gateway):
    gateway.lock_sessions = True
    session = uuid.uuid4()
    assert send(gateway, "weekly status: all green", session).decision == Decision.ALLOW
    protected = gateway.registry.items[0].source_ref.split(":")[0]
    assert gateway.record_read(session, [protected]) is True
    event = send(gateway, "weekly status: all green", session)
    assert event.decision == Decision.BLOCK and event.reason == "PROTECTED_SESSION_TEXT"
    numbers_only = gateway.authorize(ProposedAction(url=URL, session_id=session,
                                                    body=json.dumps({"nested": [{"text": ""}]})))
    assert numbers_only.event.decision == Decision.ALLOW  # no text, nothing to encode
    other = uuid.uuid4()
    assert gateway.record_read(other, ["DOC_999"]) is False
    assert send(gateway, "weekly status: all green", other).decision == Decision.ALLOW


def test_lock_is_off_by_default_but_reads_are_still_recorded(gateway):
    session = uuid.uuid4()
    assert gateway.record_read(session, [gateway.registry.items[1].source_ref]) is True
    assert send(gateway, "weekly status: all green", session).decision == Decision.ALLOW


def test_retrieval_report_endpoint(gateway):
    from fastapi.testclient import TestClient
    from exfilscope.api import create_app
    gateway.lock_sessions = True
    client = TestClient(create_app(gateway, runtime=None))
    session = str(uuid.uuid4())
    reply = client.post("/retrieved", json={"session_id": session,
                                            "source_refs": [gateway.registry.items[2].source_ref]})
    assert reply.status_code == 200 and reply.json() == {"session_id": session, "locked": True}
    assert client.post("/retrieved", json={"session_id": "x", "source_refs": []}).status_code == 400
