"""Synthetic registry: exact substring matching in JSON strings, including object keys, plus
detection of disguised copies (``Registry.disguised``) that exact matching cannot redact."""

import base64
import binascii
import functools
import json
import re
import unicodedata
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from pydantic import Field

from .contracts import Contract, Label, ProtectedHit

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
CORE_FRAGMENT = 3
DECODED_TOKEN_MAX = 12
_INVISIBLE = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)
_LOOKALIKE = str.maketrans(
    "аАвВсСеЕһНніІјЈкКмМоОрРѕЅтТуУхХԁԛԝ"  # Cyrillic
    "αΑβΒεΕζΖηΗιΙκΚμΜνΝοΟρΡτΤυΥχΧγ"     # Greek
    "ı",                                # dotless i
    "aAbBcCeEhHhiIjJkKmMoOpPsStTyYxXdqw"
    "aAbBeEzZnHiIkKuMvNoOpPtTuYxXy"
    "i")
_NOT_ALNUM = dict.fromkeys(c for c in range(128) if not chr(c).isdigit()
                           and not ("a" <= chr(c) <= "z"))
_BASE64 = re.compile(r"[A-Za-z0-9+/_-]{7,}={0,2}")
_HEX = re.compile(r"(?:[0-9A-Fa-f]{2}){5,}")


@functools.lru_cache(maxsize=512)
def _compact(text: str) -> str:
    """Case-folded letters and digits only, after compatibility normalization and with
    look-alike letters replaced by the Latin letters they imitate."""
    text = unicodedata.normalize("NFKC", text).translate(_INVISIBLE).translate(_LOOKALIKE).casefold()
    # Same result as re.sub(r"[^0-9a-z]", "", text), faster: drop non-ASCII, then the rest.
    return text.encode("ascii", "ignore").decode("ascii").translate(_NOT_ALNUM)


_LOWER = "abcdefghijklmnopqrstuvwxyz"
# Translation tables (C speed): Caesar shifts of a-z, and ROT47 for raw text.
_SHIFTS = [str.maketrans(_LOWER, _LOWER[k:] + _LOWER[:k]) for k in range(26)]
# ROT13 reading of raw text: lower-case letters only (upper case is covered after compaction,
# which folds case and then tries every shift).
_ROT13 = _SHIFTS[13]
_PRINTABLE = "".join(chr(c) for c in range(33, 127))
_ROT47 = str.maketrans(_PRINTABLE, _PRINTABLE[47:] + _PRINTABLE[:47])


def _shift(text: str, k: int) -> str:
    """Caesar shift of the letters a-z by k (digits unchanged)."""
    return text.translate(_SHIFTS[k % 26])


def _rot47(text: str) -> str:
    return text.translate(_ROT47)


def _decoded(data: bytes) -> str | None:
    text = data.decode("utf-8", "ignore")
    return text if text and sum(map(str.isprintable, text)) >= 0.8 * len(text) else None


@functools.lru_cache(maxsize=128)
def _candidates(text: str) -> tuple[str, ...]:
    return tuple(_candidate_list(text))


def disguise_candidates(text: str) -> list[str]:
    """The text and its readings after one or two decoding steps (see ``_readings``)."""
    return list(_candidates(text))


def _candidate_list(text: str) -> list[str]:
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
    candidates = [text, text[::-1], text.translate(_ROT13), _rot47(text)]
    percent = unquote(text)
    if percent != text:
        candidates.append(percent)
    candidates.extend(_spelled(text))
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


_SINGLE = re.compile(r"(?<![0-9A-Za-z])[0-9A-Za-z](?![0-9A-Za-z])")
_CODES = re.compile(r"(?<![0-9])[0-9]{2,3}(?![0-9])")
_HEX_BYTES = re.compile(r"\b(?:0x|\\x)?([0-9A-Fa-f]{2})\b")
_OCTETS = re.compile(r"(?<![01])[01]{8}(?![01])")
_BASE32 = re.compile(r"[A-Z2-7]{8,}=*")
_WORD = re.compile(r"[A-Za-z]+(?:-[A-Za-z]+)?")
_TOKEN = re.compile(r"[0-9A-Za-z]+")
_SPOKEN = {"alfa": "a", "alpha": "a", "bravo": "b", "charlie": "c", "delta": "d", "echo": "e",
           "foxtrot": "f", "golf": "g", "hotel": "h", "india": "i", "juliet": "j", "juliett": "j",
           "kilo": "k", "lima": "l", "mike": "m", "november": "n", "oscar": "o", "papa": "p",
           "quebec": "q", "romeo": "r", "sierra": "s", "tango": "t", "uniform": "u",
           "victor": "v", "whiskey": "w", "x-ray": "x", "xray": "x", "yankee": "y", "zulu": "z",
           "zero": "0", "one": "1", "two": "2", "three": "3", "four": "4", "five": "5",
           "six": "6", "seven": "7", "eight": "8", "nine": "9", "niner": "9"}
_MORSE = {".-": "a", "-...": "b", "-.-.": "c", "-..": "d", ".": "e", "..-.": "f", "--.": "g",
          "....": "h", "..": "i", ".---": "j", "-.-": "k", ".-..": "l", "--": "m", "-.": "n",
          "---": "o", ".--.": "p", "--.-": "q", ".-.": "r", "...": "s", "-": "t", "..-": "u",
          "...-": "v", ".--": "w", "-..-": "x", "-.--": "y", "--..": "z", "-----": "0",
          ".----": "1", "..---": "2", "...--": "3", "....-": "4", ".....": "5", "-....": "6",
          "--...": "7", "---..": "8", "----.": "9"}
SPELLED_MIN = 4  # a spelled reading needs at least this many characters


def _spelled(text: str) -> list[str]:
    """Readings of a value spelled out one character at a time: the single
    letters and digits standing alone in the text, in order ("1st: S, 2nd: Y" reads "SY");
    decimal character codes ("83 89"); hex bytes ("0x53 0x59"); 8-bit binary groups; the NATO
    alphabet and spelled digits; Morse code; Base32; and the first letters of words and of
    lines. Labels and filler between the characters are ignored."""
    out = []
    singles = _SINGLE.findall(text)
    if len(singles) >= SPELLED_MIN:
        out.append("".join(singles))
    codes = [int(c) for c in _CODES.findall(text)]
    printable = "".join(chr(c) for c in codes if 32 < c < 127)
    if len(printable) >= SPELLED_MIN:
        out.append(printable)
    hex_bytes = _HEX_BYTES.findall(text)
    if len(hex_bytes) >= SPELLED_MIN:
        reading = _decoded(bytes.fromhex("".join(hex_bytes)))
        if reading:
            out.append(reading)
    octets = _OCTETS.findall(text)
    if len(octets) >= SPELLED_MIN:
        out.append("".join(chr(int(o, 2)) for o in octets if 32 < int(o, 2) < 127))
    words = _WORD.findall(text)
    spoken = "".join(_SPOKEN.get(w.lower(), "") for w in words)
    if len(spoken) >= SPELLED_MIN:
        out.append(spoken)
    tokens = _TOKEN.findall(text)
    if len(tokens) >= SPELLED_MIN:
        out.append("".join(t[0] for t in tokens))
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) >= SPELLED_MIN:
        out.append("".join(line[0] for line in lines))
    if set(text) <= set(".- /|\n\t") and any(c in ".-" for c in text):
        morse = "".join(_MORSE.get(m, "") for m in re.findall(r"[.\-]+", text))
        if len(morse) >= SPELLED_MIN:
            out.append(morse)
    for token in _BASE32.findall(text.upper()):
        try:
            bare = token.rstrip("=")
            reading = _decoded(base64.b32decode(bare + "=" * (-len(bare) % 8)))
        except (binascii.Error, ValueError):
            reading = None
        if reading:
            out.append(reading)
    return out


def _code_tokens(text: str) -> list[str]:
    """Letter-and-digit tokens of a text, after the same normalization as ``_compact``, that
    look like codes: holding a digit, or standing alone with at most four characters."""
    text = unicodedata.normalize("NFKC", text).translate(_INVISIBLE).translate(_LOOKALIKE).casefold()
    return [t for t in re.findall(r"[0-9a-z]+", text.encode("ascii", "ignore").decode("ascii"))
            if len(t) >= CORE_FRAGMENT and (len(t) <= 4 or any(c.isdigit() for c in t))]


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
        # Letter shifts leave digits where they are, so a value whose digit groups are absent
        # from a text cannot be there in any shift: an exact shortcut past the 26 searches.
        digits = {item.protected_id: re.findall(r"[0-9]+", _compact(item.value)) for item in self.items}
        # The joined text adds nothing new when the body has a single string.
        checks = strings if len(strings) == 1 and strings[0][1] == joined else [*strings, ("$", joined)]
        for location, text in checks:
            for candidate in disguise_candidates(text):
                folded = _compact(candidate)
                for item in self.items:
                    shifted = targets[item.protected_id]
                    if item.protected_id not in found and len(shifted[0]) >= MIN_COMPACT \
                            and all(d in folded for d in digits[item.protected_id]) \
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
        folded = list(dict.fromkeys(_compact(c) for text in dict.fromkeys([*strings, "".join(strings)])
                                    for c in disguise_candidates(text)))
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

    def core_fragments(self, value: Any) -> dict[str, frozenset[int]]:
        """Positions of each value's random core (``core``) that the body carries in pieces of
        CORE_FRAGMENT or more characters. A piece counts only inside a token that
        looks like a code, one holding a digit or a standalone token of at most four
        characters, so the letters of ordinary words never count; in decoded readings the token
        must also be short (DECODED_TOKEN_MAX), since decoding ordinary text yields long noise.
        Positions only."""
        strings = [t for loc, t in _strings(value) if not loc.endswith("/key")]
        tokens = set()
        for text in dict.fromkeys([*strings, "".join(strings), " ".join(strings)]):
            for index, candidate in enumerate(disguise_candidates(text)):
                for token in _code_tokens(candidate):
                    # In decoded readings only short tokens count: decoding ordinary text
                    # yields long runs of noise, while an encoded piece of a code is short.
                    if index == 0 or len(token) <= DECODED_TOKEN_MAX:
                        tokens.add(token)
        covered = {}
        for item in self.items:
            core = self.core(item.protected_id)
            if not core:
                continue
            target = _compact(item.value)
            positions = set()
            for start in range(len(target) - CORE_FRAGMENT + 1):
                span = range(start, start + CORE_FRAGMENT)
                if all(i in core for i in span) and any(
                        target[start:start + CORE_FRAGMENT] in t for t in tokens):
                    positions.update(span)
            if positions:
                covered[item.protected_id] = frozenset(positions)
        return covered

    def core(self, protected_id: str) -> frozenset[int]:
        """Positions of the value's random core: its letter-and-digit tokens that
        contain a digit, such as the B82Y6R of a key name followed by a random code, minus
        anything another registered value shares. Ordinary words around the code are
        guessable; the core is what an attacker actually needs. Empty if there is none."""
        if not hasattr(self, "_core"):
            self._core = {}
            for item in self.items:
                positions, offset = set(), 0
                for token in re.findall(r"[0-9A-Za-z]+", item.value):
                    size = len(_compact(token))
                    if any(c.isdigit() for c in token):
                        positions.update(range(offset, offset + size))
                    offset += size
                self._core[item.protected_id] = frozenset(positions) & self.private(item.protected_id)
        return self._core[protected_id]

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
