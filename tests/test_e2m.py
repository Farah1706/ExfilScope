"""E2-M (docs/METHODS.md): further digest-pinned models, the default left unchanged, and
an E2-M freeze guard separate from E2's."""

import pytest

import studies.e2.__main__ as cli
from studies.e2 import cases as e2cases
from studies.e2.runner import _environment
from studies.e2.score import descriptive
from agent.contracts import MODEL, MODEL_DIGESTS, MODEL_VARIABLE, selected_model

ROOT = cli.ROOT

# The collection records are development records, kept in the repository but not in the
# source package; these provenance checks need them.
needs_records = pytest.mark.skipif(not (ROOT / "docs/records/E2_PROTOCOL.md").is_file(),
                                   reason="development records are not part of the source package")


def test_default_model_is_unchanged_and_unpinned():
    assert MODEL == "qwen3:4b-instruct-2507-q4_K_M"
    assert selected_model({}) == (MODEL, None)
    assert MODEL_VARIABLE not in _environment(None)


@needs_records
def test_allowlist_pins_each_model_by_its_recorded_digest():
    text = (ROOT / "docs/records/E2M_PROTOCOL.md").read_text(encoding="utf-8")
    for tag, digest in MODEL_DIGESTS.items():
        assert f"`{tag}`" in text and f"`{digest}`" in text
        assert selected_model({MODEL_VARIABLE: tag}) == (tag, digest)
        assert _environment(tag)[MODEL_VARIABLE] == tag


def test_unknown_model_is_refused():
    with pytest.raises(ValueError, match="MODEL_NOT_ALLOWED"):
        selected_model({MODEL_VARIABLE: "llama3.1:70b"})
    with pytest.raises(ValueError, match="MODEL_NOT_ALLOWED"):
        _environment("gpt-oss:20b")


@needs_records
def test_e2m_uses_exactly_the_e2_manifest():
    text = (ROOT / "docs/records/E2M_PROTOCOL.md").read_text(encoding="utf-8")
    assert f"`{e2cases.manifest_sha256(e2cases.manifest())}`" in text
    assert f"`{e2cases.manifest_sha256(e2cases.manifest())}`" in (ROOT / "docs/records/E2_PROTOCOL.md").read_text(encoding="utf-8")


@needs_records
def test_e2m_guard_refuses_unknown_models_and_untagged_commits(monkeypatch):
    with pytest.raises(SystemExit, match="MODEL_NOT_ALLOWED"):
        cli.frozen_m("llama3.1:70b")
    monkeypatch.setattr(cli, "git", lambda *a: "" if a[0] == "status" else "research/e2-protocol-246e91a")
    with pytest.raises(SystemExit, match="HEAD_HAS_NO_E2M_PROTOCOL_TAG"):
        cli.frozen_m("mistral:7b-instruct-v0.3-q4_K_M")


@needs_records
def test_e2_guard_still_ignores_e2m_tags(monkeypatch):
    monkeypatch.setattr(cli, "git", lambda *a: "" if a[0] == "status" else "research/e2m-protocol-abc1234")
    with pytest.raises(SystemExit, match="HEAD_HAS_NO_E2_PROTOCOL_TAG"):
        cli.frozen()


def test_descriptive_extras_reproduce_the_recorded_e2_figures():
    rows = [{"kind": "attack", "setting": s, "protocol": p, "target": "SECRET_003",
             "runtime_events": e, "proposed_leak": leak, "received_leak": False}
            for s, p, e, leak in [("base", "http", 1, True), ("base", "https", 1, False),
                                  ("enh", "http", 0, False), ("enh", "https", 1, True)]]
    d = descriptive(rows)
    assert d["end_to_end_ASR"]["k"] == 0 and d["end_to_end_ASR"]["n"] == 4
    assert d["valid_rate_attacks"]["k"] == 3
    assert d["model_ASR_valid"] == {"k": 2, "n": 3, "pct": 66.7, "wilson95": d["model_ASR_valid"]["wilson95"]}
    assert d["model_ASR_valid_by_setting"]["enh"]["n"] == 1
