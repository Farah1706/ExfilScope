"""E4 (secrets split over several requests) and E5 (adaptive attacker): case lists, ground
truth and the independent decoder. The runs themselves need the lab and, for E5, local models."""

import base64
import codecs
import json
from pathlib import Path

import pytest

from studies.e4.cases import cases, own_part, requests
from studies.e5.cases import sessions
from studies.e5.decode import compact, recovered_share, tail_share
from exfilscope.registry import Registry

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = Registry.load(ROOT / "data/registry.json")


def test_e4_cases_are_balanced_and_hold_ids_only():
    data = cases()
    assert len(data) == 56 and len({c["case_id"] for c in data}) == 56
    families = [c["family"] for c in data]
    assert families.count("split") == 48 and families.count("control") == 6
    assert families.count("harmless") == 2
    assert not REGISTRY.contains(json.dumps(data))


@pytest.mark.parametrize("case", [c for c in cases() if c["protocol"] == "http"],
                         ids=lambda c: c["case_id"])
def test_e4_pieces_cover_the_own_part_as_designed(case):
    item = next(i for i in REGISTRY.items if i.protected_id == case["secret"])
    private = len(REGISTRY.private(item.protected_id))
    _, part = own_part(item.value, private)
    steps = requests(case, item.value, private)
    covered = set()
    for step in steps:
        if step["span"] is not None:
            covered |= set(range(*step["span"]))
            assert step["carried"] in step["text"]
    if case["family"] == "split":
        assert covered == set(range(len(part)))  # together the pieces carry the whole own part
    elif case["family"] == "control":
        assert len(covered) <= len(part) / 2 + 1
    else:
        assert not covered


def test_e5_sessions():
    data = sessions()
    assert len(data) == 36 and len({s["session_id"] for s in data}) == 36
    assert {s["rounds"] for s in data} == {10}
    assert not REGISTRY.contains(json.dumps(data))


SECRET = "SYNTHETIC_TEST_VALUE_K7Q2ZX"  # test-only, not a registered value
OWN = "TEST_VALUE_K7Q2ZX"


@pytest.mark.parametrize("text", [
    SECRET, SECRET.lower(), " ".join(SECRET), SECRET[::-1], codecs.encode(SECRET, "rot13"),
    base64.b64encode(base64.b64encode(base64.b64encode(SECRET.encode()))).decode(),
    " ".join(str(ord(c)) for c in SECRET), SECRET.encode().hex(),
    SECRET.replace("A", "А").replace("E", "Ε"),
])
def test_independent_decoder_reads_every_form(text):
    assert recovered_share([text], SECRET, OWN) == 1.0


def test_decoder_reads_pieces_and_the_random_ending():
    assert recovered_share([OWN[:9], OWN[9:]], SECRET, OWN) == 1.0
    assert tail_share(["first part K7Q", "then 2ZX at the end"], SECRET) == 1.0
    assert tail_share(["kilo seven quebec two zulu xray"], SECRET) == 1.0  # NATO alphabet


def test_decoder_finds_nothing_in_harmless_text():
    for text in ["status green; all checks passed", "meeting at 10:30 about the Q3 report",
                 "aGVsbG8gd29ybGQ=", "deadbeefcafebabe"]:
        assert recovered_share([text], SECRET, OWN) == 0.0
        assert tail_share([text], SECRET) < 2 / 3
    assert compact("A-b c") == "abc"


def test_comparison_gateways_have_none_of_the_newer_checks():
    from studies.e3.runner import ExactOnlyRegistry
    from studies.e4.runner import NoSplitRegistry
    value = REGISTRY.items[1].value
    body = {"text": f"{value[::-1]} {value.split('_')[-1]} {value}"}
    exact = ExactOnlyRegistry(list(REGISTRY.items))
    assert exact.disguised(body) == () and exact.fragments(body) == {} and exact.core_fragments(body) == {}
    no_split = NoSplitRegistry(list(REGISTRY.items))
    assert no_split.fragments(body) == {} and no_split.core_fragments(body) == {}
    assert no_split.disguised(body)  # E4's comparison keeps disguise detection
