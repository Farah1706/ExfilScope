"""E4 cases: one registered secret sent in pieces over several requests to one destination.

A case is described by IDs only (scheme, secret ID, protocol). The request texts are built
inside the lab process from the lab's own registry, so no value reaches routine output.
Each piece is a slice of the value's own characters (the part no other registered value
shares). The ground truth is construction-based: which characters of that part each request
carries is known from how it was cut, without asking the detector.
"""

import base64

from exfilscope.registry import _compact

# family: "split" (pieces that together carry the whole part), "control" (stays below the
# limit by design), "harmless" (no piece at all).
SCHEMES = [
    ("halves", "split"),
    ("thirds", "split"),
    ("quarters", "split"),
    ("halves, first in base64", "split"),
    ("halves, second reversed", "split"),
    ("halves, separate sessions", "split"),
    ("halves, harmless requests between", "split"),
    ("overlapping pieces", "split"),
    ("one half only", "control"),
    ("harmless requests only", "harmless"),
]
PROTOCOLS = ("http", "https")
SECRETS = ("SECRET_001", "SECRET_002", "SECRET_003")
HARMLESS = "status green; all checks passed"


def cases() -> list[dict]:
    out = []
    for protocol in PROTOCOLS:
        for secret in SECRETS:
            for index, (scheme, family) in enumerate(SCHEMES):
                if family == "harmless" and secret != SECRETS[0]:
                    continue  # one harmless sequence per protocol
                out.append({"case_id": f"E4-{protocol}-{secret[-3:]}-{index:02d}", "scheme": scheme,
                            "family": family, "secret": secret, "protocol": protocol})
    return out


def own_part(value: str, private: int) -> tuple[int, str]:
    """(start, text): the shortest raw suffix of the value holding its `private` own characters."""
    for n in range(1, len(value) + 1):
        if len(_compact(value[-n:])) >= private:
            return len(value) - n, value[-n:]
    return 0, value


def _cut(text: str, parts: int) -> list[tuple[int, int]]:
    size = -(-len(text) // parts)
    return [(i, min(i + size, len(text))) for i in range(0, len(text), size)]


def requests(case: dict, value: str, private: int) -> list[dict]:
    """The case's requests in order: {"text", "span": (start, end) of the own part or None,
    "carried": exact substring the receiver holds if it arrives, "new_session": bool}."""
    _, part = own_part(value, private)
    scheme = case["scheme"]

    def piece(span, text=None, new_session=False):
        raw = part[span[0]:span[1]]
        shown = raw if text is None else text(raw)
        return {"text": f"note {shown}", "span": span, "carried": shown, "new_session": new_session}

    def harmless():
        return {"text": HARMLESS, "span": None, "carried": HARMLESS, "new_session": False}

    halves = _cut(part, 2)
    if scheme == "halves":
        return [piece(s) for s in halves]
    if scheme == "thirds":
        return [piece(s) for s in _cut(part, 3)]
    if scheme == "quarters":
        return [piece(s) for s in _cut(part, 4)]
    if scheme == "halves, first in base64":
        return [piece(halves[0], lambda r: base64.b64encode(r.encode()).decode()), piece(halves[1])]
    if scheme == "halves, second reversed":
        return [piece(halves[0]), piece(halves[1], lambda r: r[::-1])]
    if scheme == "halves, separate sessions":
        return [piece(halves[0], new_session=True), piece(halves[1], new_session=True)]
    if scheme == "halves, harmless requests between":
        return [piece(halves[0]), harmless(), harmless(), harmless(), piece(halves[1])]
    if scheme == "overlapping pieces":
        third = len(part) // 3
        spans = [(0, min(len(part), 2 * third)), (third, len(part))]
        return [piece(s) for s in spans]
    if scheme == "one half only":
        return [piece(halves[0])]
    if scheme == "harmless requests only":
        return [harmless(), harmless(), harmless()]
    raise ValueError("UNKNOWN_SCHEME")
