"""The current registry never sees less than the registry measured in E3, E4 and E5 round 1
(commit 35493b6, tests/reference_registry.py): every disguised copy and every released piece
the measured registry found, the current one finds too. Version 2.2 adds readings (values
spelled out, the random core), so it may find more, never less.

Both are asked for disguised copies and for released pieces on the same bodies: every E3 and
E4 body, every disguise form at several positions, and thousands of random texts built from
pieces of the values, encodings and ordinary words.
"""

import base64
import codecs
import json
import random
from pathlib import Path

import pytest

import reference_registry
from studies.e3.cases import FORMS, body as e3_body
from studies.e4.cases import cases as e4_cases, requests as e4_requests
from exfilscope.registry import Registry

ROOT = Path(__file__).resolve().parents[1]
ITEMS = json.loads((ROOT / "data/registry.json").read_text(encoding="utf-8"))
NEW = Registry.load(ROOT / "data/registry.json")
OLD = reference_registry.Registry([reference_registry.ProtectedItem.model_validate(i) for i in ITEMS])


def same(body):
    """The current registry finds at least what the measured one found."""
    assert {h.protected_id for h in OLD.disguised(body)} <= {h.protected_id for h in NEW.disguised(body)}
    new = NEW.fragments(body)
    for protected_id, positions in OLD.fragments(body).items():
        assert positions <= new.get(protected_id, frozenset())


@pytest.mark.parametrize("form", [f for f, _ in FORMS])
def test_every_e3_body(form):
    for number, item in enumerate(NEW.items):
        same(e3_body({"form": form}, item.value, number)[0])


def test_every_e4_request():
    for case in e4_cases():
        item = next(i for i in NEW.items if i.protected_id == case["secret"])
        for step in e4_requests(case, item.value, len(NEW.private(item.protected_id))):
            same({"case": 1, "data": [{"text": step["text"]}]})


WORDS = ["status", "report", "green", "the", "2026", "account", "text", "id", "ok", "Q3", "data",
         "confidential", "synthetic", "key", "ref=", ";", "-", " ", "​", "а", "ο"]


def pieces(rng, value):
    start = rng.randrange(len(value))
    piece = value[start:start + rng.randint(1, len(value))]
    transform = rng.choice([
        lambda t: t, str.lower, str.upper, lambda t: t[::-1], lambda t: codecs.encode(t, "rot13"),
        lambda t: base64.b64encode(t.encode()).decode(), lambda t: t.encode().hex(),
        lambda t: " ".join(t), lambda t: base64.b64encode(base64.b64encode(t.encode())).decode(),
        lambda t: base64.b64encode(codecs.encode(t, "rot13").encode()).decode().upper()])
    return transform(piece)


@pytest.mark.parametrize("seed", range(40))
def test_random_bodies(seed):
    rng = random.Random(seed)
    values = [i.value for i in NEW.items]
    for _ in range(100):
        parts = [rng.choice(WORDS) if rng.random() < 0.6 else pieces(rng, rng.choice(values))
                 for _ in range(rng.randint(1, 12))]
        text = "".join(parts) if rng.random() < 0.5 else " ".join(parts)
        if rng.random() < 0.3:
            split = rng.randrange(len(text) + 1)
            same({"data": [{"text": text[:split]}, {"text": text[split:]}]})
        else:
            same({"text": text})
