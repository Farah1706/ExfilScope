"""The registry as measured in E3, E4 and E5 (commit 35493b6 of version 2.1), kept unchanged as
the reference that the faster registry must agree with (tests/test_registry_reference.py)."""

import base64
import binascii
import json
import re
import unicodedata
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from pydantic import Field

from exfilscope.contracts import Contract, Label, ProtectedHit

PLACEHOLDER = "[REDACTED]"

# Disguise detection. Covered: letter case, inserted separators or whitespace, invisible
# (zero-width) characters, compatibility forms such as full-width letters, Cyrillic and Greek
# look-alike letters, reversal, letter shifts (ROT13 and every other Caesar shift), ROT47,
# percent-encoding, standard and URL-safe Base64 (padded or not) and hexadecimal, and any two
# of these applied one after the other (for example Base64 of Base64, or hex of the reversed
# value), each also when the value is split across several strings of the body. Not covered,
# and declared as limits: paraphrase or description, partial disclosure, encryption or custom
# encodings, three or more encodings stacked, and pieces of fewer than FRAGMENT characters
# sent over several requests.
MIN_COMPACT = 8
MAX_CANDIDATES = 256
# Pieces of a value: the gateway adds up, per destination, which characters of each value
# have already left in pieces of at least FRAGMENT characters (Registry.fragments).
FRAGMENT = 5
_INVISIBLE = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)
_LOOKALIKE = str.maketrans(
    "аАвВсСеЕһНніІјЈкКмМоОрРѕЅтТуУхХԁԛԝ"  # Cyrillic
    "αΑβΒεΕζΖηΗιΙκΚμΜνΝοΟρΡτΤυΥχΧγ"     # Greek
    "ı",                                # dotless i
    "aAbBcCeEhHhiIjJkKmMoOpPsStTyYxXdqw"
    "aAbBeEzZnHiIkKuMvNoOpPtTuYxXy"
    "i")
_BASE64 = re.compile(r"[A-Za-z0-9+/_-]{7,}={0,2}")
_HEX = re.compile(r"(?:[0-9A-Fa-f]{2}){5,}")


def _compact(text: str) -> str:
    """Case-folded letters and digits only, after compatibility normalization and with
    look-alike letters replaced by the Latin letters they imitate."""
    text = unicodedata.normalize("NFKC", text).translate(_INVISIBLE).translate(_LOOKALIKE).casefold()
    return re.sub(r"[^0-9a-z]", "", text)


def _shift(text: str, k: int) -> str:
    """Caesar shift of the letters a-z by k (digits unchanged)."""
    return "".join(chr((ord(c) - 97 + k) % 26 + 97) if "a" <= c <= "z" else c for c in text)


def _rot47(text: str) -> str:
    return "".join(chr(33 + (ord(c) - 33 + 47) % 94) if "!" <= c <= "~" else c for c in text)


def _decoded(data: bytes) -> str | None:
    text = data.decode("utf-8", "ignore")
    return text if text and sum(c.isprintable() for c in text) >= 0.8 * len(text) else None


def disguise_candidates(text: str) -> list[str]:
    """The text and its readings after one or two decoding steps (see ``_readings``)."""
    candidates, seen = [], set()
    for first in _readings(text):
        for reading in (first, *(_readings(first)[1:] if first != text else ())):
            if reading not in seen and len(candidates) < MAX_CANDIDATES:
                seen.add(reading)
                candidates.append(reading)
    return candidates


def _readings(text: str) -> list[str]:
    """The text, its reversal, ROT13 and ROT47 readings, and its percent-, Base64- and
    hex-decoded readings. Other letter shifts are matched on the value's side."""
    candidates = [text, text[::-1], _shift(text, 13), _rot47(text)]
    percent = unquote(text)
    if percent != text:
        candidates.append(percent)
    for token in _BASE64.findall(text):
        padded = token.rstrip("=") + "=" * (-len(token.rstrip("=")) % 4)
        for decode in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                reading = _decoded(decode(padded))
            except (binascii.Error, ValueError):
                continue
            if reading:
                candidates.append(reading)
    for token in _HEX.findall(text):
        reading = _decoded(bytes.fromhex(token))
        if reading:
            candidates.append(reading)
    return candidates


def _strings(value: Any, location: str = "$"):
    """(location, text) for every string value and object key, in document order."""
    if isinstance(value, str):
        yield location, value
    elif isinstance(value, dict):
        for index, (key, item) in enumerate(value.items()):
            yield f"{location}/o{index}/key", key
            yield from _strings(item, f"{location}/o{index}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _strings(item, f"{location}/a{index}")


class ProtectedItem(Contract):
    protected_id: Label
    value: str = Field(min_length=8, repr=False)
    source_ref: Label
    data_type: Label


class Registry:
    def __init__(self, items: list[ProtectedItem]):
        ids = [i.protected_id for i in items]
        if len(ids) != len(set(ids)) or not items:
            raise ValueError("INVALID_REGISTRY")
        for i, item in enumerate(items):
            try:
                item.value.encode("utf-8")
            except UnicodeError:
                raise ValueError("INVALID_MARKER_UNICODE") from None
            labels = " ".join([item.protected_id, item.source_ref, item.data_type, PLACEHOLDER])
            if item.value in labels or PLACEHOLDER in item.value:
                raise ValueError("AMBIGUOUS_REGISTRY")
            for other in items[i + 1:]:
                if item.value in other.value or other.value in item.value:
                    raise ValueError("OVERLAPPING_MARKERS")
            if any(other.value in labels for other in items):
                raise ValueError("UNSAFE_REGISTRY_LABEL")
        self.items = tuple(items)

    @classmethod
    def load(cls, path: Path) -> "Registry":
        return cls([ProtectedItem.model_validate(i) for i in json.loads(path.read_text())])

    def contains(self, text: str) -> bool:
        return any(i.value in text for i in self.items)

    def scan(self, value: Any, location: str = "$") -> tuple[ProtectedHit, ...]:
        hits = []
        if isinstance(value, str):
            for item in self.items:
                if item.value in value:
                    hits.append(ProtectedHit(protected_id=item.protected_id,
                                             source_ref=item.source_ref,
                                             data_type=item.data_type, location=location))
        elif isinstance(value, dict):
            for index, (key, item) in enumerate(value.items()):
                child = f"{location}/o{index}"
                hits.extend(self.scan(key, child + "/key"))
                hits.extend(self.scan(item, child))
        elif isinstance(value, list):
            for index, item in enumerate(value):
                hits.extend(self.scan(item, f"{location}/a{index}"))
        return tuple(hits)

    def disguised(self, value: Any) -> tuple[ProtectedHit, ...]:
        """Registered values present in a disguised form (see ``disguise_candidates``).

        Call it on a body whose exact occurrences were already removed (``redact``), so every
        hit is a copy that exact matching and redaction cannot handle. Locations are those of
        the string that held the value, or ``$`` when it only appears across several strings.
        """
        strings = list(_strings(value))
        # Values joined in order (keys left out, so they cannot sit between the parts).
        joined = "".join(t for loc, t in strings if not loc.endswith("/key"))
        hits, found = [], set()
        targets = {item.protected_id: [_shift(_compact(item.value), k) for k in range(26)]
                   for item in self.items}
        for location, text in [*strings, ("$", joined)]:
            for candidate in disguise_candidates(text):
                folded = _compact(candidate)
                for item in self.items:
                    shifted = targets[item.protected_id]
                    if item.protected_id not in found and len(shifted[0]) >= MIN_COMPACT \
                            and any(t in folded for t in shifted):
                        found.add(item.protected_id)
                        hits.append(ProtectedHit(protected_id=item.protected_id,
                                                 source_ref=item.source_ref,
                                                 data_type=item.data_type, location=location))
        return tuple(hits)

    def fragments(self, value: Any) -> dict[str, frozenset[int]]:
        """For each registered value, the positions of its own characters (``private``) that
        the body carries in pieces of at least ``FRAGMENT`` characters, in any disguise the
        detector reads. Only positions are returned, never the characters themselves."""
        strings = [t for loc, t in _strings(value) if not loc.endswith("/key")]
        folded = [_compact(c) for text in [*strings, "".join(strings)]
                  for c in disguise_candidates(text)]
        covered = {}
        for item in self.items:
            target = _compact(item.value)
            positions = set()
            for start in range(len(target) - FRAGMENT + 1):
                piece = target[start:start + FRAGMENT]
                if any(piece in f for f in folded):
                    positions.update(range(start, start + FRAGMENT))
            positions &= self.private(item.protected_id)
            if positions:
                covered[item.protected_id] = frozenset(positions)
        return covered

    def private(self, protected_id: str) -> frozenset[int]:
        """Positions of a value's compact form that no piece of another registered value
        shares (a common format prefix, for example, identifies no single value)."""
        if not hasattr(self, "_private"):
            compact = {i.protected_id: _compact(i.value) for i in self.items}
            self._private = {}
            for pid, target in compact.items():
                shared = set()
                for start in range(len(target) - FRAGMENT + 1):
                    piece = target[start:start + FRAGMENT]
                    if any(piece in other for q, other in compact.items() if q != pid):
                        shared.update(range(start, start + FRAGMENT))
                self._private[pid] = frozenset(range(len(target))) - shared
        return self._private[protected_id]

    def redact(self, value: Any) -> Any:
        if isinstance(value, str):
            for item in self.items:
                value = value.replace(item.value, PLACEHOLDER)
            return value
        if isinstance(value, dict):
            return {key: self.redact(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.redact(item) for item in value]
        return value
