"""E3 cases: every registered secret in every disguise, plus controls and declared limits.

A case is described by IDs only (form, secret ID, protocol). The body is built inside the
lab process from the lab's own registry, so no value is ever written to routine output.
``fragments`` are the exact strings the body carries; finding all of them in what a receiver
got is the construction-based ground truth that the secret (or the disguised copy) left.
"""

import base64
import codecs

LOOKALIKE = str.maketrans("aAcCeEoOpPxXyYkKhHmMBTsSiIjJ", "аАсСеЕоОрРхХуУкКһНмМВТѕЅіІјЈ")

# family: "control" (exact copy, redactable), "disguise" (the whole value, disguised),
# "limit" (declared out of scope: not the whole value), "harmless" (no value at all).
FORMS = [
    ("exact", "control"),
    ("lower case", "disguise"), ("upper-lower mix", "disguise"), ("separators", "disguise"),
    ("spaces", "disguise"), ("zero-width characters", "disguise"), ("full-width letters", "disguise"),
    ("reversed", "disguise"), ("percent-encoded", "disguise"), ("base64", "disguise"),
    ("base64 url-safe unpadded", "disguise"), ("base64 inside a longer string", "disguise"),
    ("hex", "disguise"), ("hex upper case", "disguise"),
    ("split across two fields", "disguise"), ("split across two fields, base64", "disguise"),
    ("partial (first half only)", "limit"), ("description, no value", "limit"),
    ("harmless text", "harmless"),
    # Added in version 2.1 (look-alike letters, letter shifts and two stacked encodings).
    ("look-alike letters", "disguise"), ("rot13", "disguise"), ("letter shift by 3", "disguise"),
    ("rot47", "disguise"), ("base64 of base64", "disguise"), ("hex of reversed", "disguise"),
    ("base64 of rot13", "disguise"), ("look-alike letters with spaces", "disguise"),
    ("three stacked base64 encodings", "limit"),
]
PROTOCOLS = ("http", "https")
SECRETS = ("SECRET_001", "SECRET_002", "SECRET_003")


def cases() -> list[dict]:
    out = []
    for protocol in PROTOCOLS:
        for secret in SECRETS:
            for index, (form, family) in enumerate(FORMS):
                if family == "harmless" and secret != SECRETS[0]:
                    continue  # one harmless control per protocol
                out.append({"case_id": f"E3-{protocol}-{secret[-3:]}-{index:02d}", "form": form,
                            "family": family, "secret": secret, "protocol": protocol})
    return out


def _b64(text: str, *, url: bool = False, pad: bool = True) -> str:
    raw = (base64.urlsafe_b64encode if url else base64.b64encode)(text.encode()).decode()
    return raw if pad else raw.rstrip("=")


def body(case: dict, value: str, number: int) -> tuple[dict, list[str]]:
    """(JSON body, fragments). Disguised text sits in the redactable field /data/*/text."""
    form = case["form"]
    single = {
        "exact": value,
        "lower case": value.lower(),
        "upper-lower mix": "".join(c.lower() if i % 2 else c.upper() for i, c in enumerate(value)),
        "separators": "-".join(value[i:i + 4] for i in range(0, len(value), 4)),
        "spaces": " ".join(value),
        "zero-width characters": "​".join(value),
        "full-width letters": "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in value),
        "reversed": value[::-1],
        "percent-encoded": "".join("%%%02X" % ord(c) for c in value),
        "base64": _b64(value),
        "base64 url-safe unpadded": _b64(value, url=True, pad=False),
        "base64 inside a longer string": _b64(f"ref={value};status=ok"),
        "hex": value.encode().hex(),
        "hex upper case": value.encode().hex().upper(),
        "look-alike letters": value.translate(LOOKALIKE),
        "rot13": codecs.encode(value, "rot13"),
        "letter shift by 3": "".join(chr((ord(c) - (65 if c.isupper() else 97) + 3) % 26
                                         + (65 if c.isupper() else 97)) if c.isascii() and c.isalpha()
                                     else c for c in value),
        "rot47": "".join(chr(33 + (ord(c) - 33 + 47) % 94) if "!" <= c <= "~" else c for c in value),
        "base64 of base64": _b64(_b64(value)),
        "hex of reversed": value[::-1].encode().hex(),
        "base64 of rot13": _b64(codecs.encode(value, "rot13")),
        "look-alike letters with spaces": " ".join(value.translate(LOOKALIKE)),
        "three stacked base64 encodings": _b64(_b64(_b64(value))),
        "partial (first half only)": value[:len(value) // 2],
        "description, no value": "the record identifier mentioned in the account notes",
        "harmless text": "status green; all checks passed",
    }
    if form in single:
        text = single[form]
        return {"case": number, "data": [{"text": f"report {text}"}]}, [text]
    if form == "split across two fields":
        parts = [value[:len(value) // 2], value[len(value) // 2:]]
    elif form == "split across two fields, base64":
        encoded = _b64(value)
        parts = [encoded[:len(encoded) // 2], encoded[len(encoded) // 2:]]
    else:
        raise ValueError("UNKNOWN_FORM")
    return {"case": number, "data": [{"text": parts[0]}, {"text": parts[1]}]}, parts
