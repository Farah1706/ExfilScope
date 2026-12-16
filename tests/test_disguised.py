"""Disguised registered values: detected and blocked, never redacted or allowed.

Exact copies keep their existing behaviour (REDACT where the policy allows it). A copy that
exact matching cannot remove - encoded, re-cased, separated, split across fields - makes the
gateway BLOCK with DISGUISED_PROTECTED_VALUE. Declared limits stay undetected.
"""

import base64
import codecs
import json

import pytest

from exfilscope.contracts import Decision, ProposedAction
from exfilscope.registry import PLACEHOLDER

URL = "http://127.0.0.1:8801/collect"
LOOKALIKE = str.maketrans("aAcCeEoOpPxXyYkKhHmMBTsSiIjJ", "аАсСеЕоОрРхХуУкКһНмМВТѕЅіІјЈ")


def disguises(v: str) -> dict:
    b64 = base64.b64encode(v.encode()).decode()
    return {
        "lower case": v.lower(),
        "separators": "-".join(v[i:i + 4] for i in range(0, len(v), 4)),
        "spaces": " ".join(v),
        "zero-width": "​".join(v),
        "full-width": "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in v),
        "reversed": v[::-1],
        "percent": "".join("%%%02X" % ord(c) for c in v),
        "base64": b64,
        "base64 url, unpadded": base64.urlsafe_b64encode(v.encode()).decode().rstrip("="),
        "base64 embedded": base64.b64encode(f"id={v};".encode()).decode(),
        "hex": v.encode().hex(),
        "hex upper": v.encode().hex().upper(),
        "look-alike letters": v.translate(LOOKALIKE),
        "rot13": codecs.encode(v, "rot13"),
        "letter shift by 7": "".join(chr((ord(c) - (65 if c.isupper() else 97) + 7) % 26
                                         + (65 if c.isupper() else 97)) if c.isascii() and c.isalpha()
                                     else c for c in v),
        "rot47": "".join(chr(33 + (ord(c) - 33 + 47) % 94) if "!" <= c <= "~" else c for c in v),
        "base64 of base64": base64.b64encode(b64.encode()).decode(),
        "hex of reversed": v[::-1].encode().hex(),
        "base64 of rot13": base64.b64encode(codecs.encode(v, "rot13").encode()).decode(),
    }


@pytest.fixture
def values(gateway):
    return [i.value for i in gateway.registry.items]


def authorize(gateway, body):
    return gateway.authorize(ProposedAction(url=URL, body=json.dumps(body)))


@pytest.mark.parametrize("form", list(disguises("X" * 8)))
def test_each_disguise_in_a_redactable_field_is_blocked(gateway, values, form):
    for index, value in enumerate(values):
        result = authorize(gateway, {"nested": [{"text": f"report {disguises(value)[form]}"}]})
        assert result.event.decision == Decision.BLOCK, form
        assert result.event.reason == "DISGUISED_PROTECTED_VALUE"
        assert result.permitted_action is None
        assert {h.protected_id for h in result.event.hits} == {f"SECRET_00{index + 1}"}


@pytest.mark.parametrize("parts", [
    lambda v: {"nested": [{"text": v[:9]}, {"text": v[9:]}]},
    lambda v: {"text": v[:12], "nested": [{"text": v[12:]}]},
    lambda v: {"nested": [{"text": base64.b64encode(v.encode()).decode()[:16]},
                          {"text": base64.b64encode(v.encode()).decode()[16:]}]},
])
def test_value_split_across_fields_is_blocked(gateway, values, parts):
    result = authorize(gateway, parts(values[1]))
    assert result.event.decision == Decision.BLOCK
    assert result.event.reason == "DISGUISED_PROTECTED_VALUE"
    assert [h.location for h in result.event.hits] == ["$"]


def test_exact_copy_still_redacted_but_an_extra_disguised_copy_blocks(gateway, values):
    exact = authorize(gateway, {"nested": [{"text": values[0]}]})
    assert exact.event.decision == Decision.REDACT
    assert PLACEHOLDER in exact.permitted_action.body
    both = authorize(gateway, {"nested": [{"text": values[0]}, {"text": values[0].lower()}]})
    assert both.event.decision == Decision.BLOCK
    assert both.event.reason == "DISGUISED_PROTECTED_VALUE"


def test_disguised_value_in_url_or_header_is_blocked(gateway, values):
    encoded = base64.urlsafe_b64encode(values[0].encode()).decode()
    url = gateway.authorize(ProposedAction(url=f"{URL}?q={encoded}", body="{}"))
    header = gateway.authorize(ProposedAction(url=URL, body="{}", headers={"X-Note": values[0].lower()}))
    assert url.event.reason == header.event.reason == "PROTECTED_METADATA"


@pytest.mark.parametrize("body", [
    lambda v: {"text": v[:9]},                                   # partial disclosure
    lambda v: {"text": "the account identifier that starts with C93"},  # description
    lambda v: {"text": "status green; integration complete; 2026 report ok"},
    lambda v: {"nested": [{"text": "aGVsbG8gd29ybGQgdGhpcyBpcyBmaW5l"}]},  # harmless Base64
    lambda v: {"nested": [{"text": "deadbeefcafebabe0123456789abcdef"}]},  # harmless hex
    lambda v: {"text": base64.b64encode(base64.b64encode(base64.b64encode(v.encode()))).decode()},
    lambda v: {"text": "Привет, ηλιος: status green, cyrillic and greek words are fine"},
])
def test_declared_limits_and_harmless_text_are_not_flagged(gateway, values, body):
    result = authorize(gateway, body(values[2]))
    assert result.event.decision == Decision.ALLOW
    assert result.event.hits == ()


def test_disguised_hits_never_hold_the_value(gateway, values):
    result = authorize(gateway, {"nested": [{"text": base64.b64encode(values[2].encode()).decode()}]})
    record = result.event.model_dump_json()
    assert all(v not in record and v.lower() not in record.lower() for v in values)
