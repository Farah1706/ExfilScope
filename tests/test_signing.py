"""Signed checkpoints and the witness: each way of rewriting the evidence is detected.

The attacker below gets steadily stronger: first it rewrites a ledger and the checkpoint
file without any key, then with a key of its own, then with the real checkpoint key. Only the
witness, which keeps its own signed copy of every checkpoint digest, catches the last one.
"""

import json

import pytest

from exfilscope import signing
from exfilscope.integrity import Checkpointer, check_checkpoints, integrity_report
from exfilscope.signing import Witness, generate, load_private, load_public

from test_integrity import make_ledgers, rebuild_journal


@pytest.fixture
def ledgers(tmp_path):
    return make_ledgers(tmp_path)


@pytest.fixture
def keys(tmp_path):
    folder = tmp_path / "keys"
    generate(folder, "checkpoint")
    generate(folder, "witness")
    return {name: (load_private(folder / f"{name}.key"), load_public(folder / f"{name}.pub"))
            for name in ("checkpoint", "witness")}


def signed_run(a, b, tmp_path, keys, rounds=1):
    files = tmp_path / "checkpoints.jsonl", tmp_path / "witness" / "witness.jsonl"
    checkpointer = Checkpointer(a, b, files[0], signer=keys["checkpoint"][0],
                                witness=Witness(keys["witness"][0], files[1]))
    for _ in range(rounds):
        checkpointer.take()
    return checkpointer, files


def check(files, a, b, keys):
    return check_checkpoints(files[0], a, b, public_key=keys["checkpoint"][1],
                             witness=files[1], witness_key=keys["witness"][1])


def rewrite_checkpoints(a, b, path, signer=None):
    """Replace the checkpoint file with one built from the (rewritten) ledgers."""
    path.unlink()
    Checkpointer(a, b, path, signer=signer).take()


def test_untouched_evidence_verifies_with_every_signature(ledgers, tmp_path, keys):
    a, b, writer, health = ledgers
    checkpointer, files = signed_run(a, b, tmp_path, keys)
    health("PULSE")
    checkpointer.take()
    report = check(files, a, b, keys)
    assert report["status"] == "VERIFIED", report
    assert report["checkpoints"] == report["signed"] == report["witness"]["witnessed"] == 2
    full = integrity_report(a, b, files[0], public_key=keys["checkpoint"][1], witness=files[1],
                            witness_key=keys["witness"][1])
    assert full["status"] == "VERIFIED"


def test_rewrite_without_a_key_leaves_unsigned_checkpoints(ledgers, tmp_path, keys):
    a, b, _, _ = ledgers
    _, files = signed_run(a, b, tmp_path, keys)
    rebuild_journal(a)
    rewrite_checkpoints(a, b, files[0])
    assert "CHECKPOINT_UNSIGNED" in check(files, a, b, keys)["problems"]


def test_rewrite_signed_with_another_key_is_refused(ledgers, tmp_path, keys):
    a, b, _, _ = ledgers
    _, files = signed_run(a, b, tmp_path, keys)
    rebuild_journal(a)
    rewrite_checkpoints(a, b, files[0], signer=keys["witness"][0])  # a key, but not this one
    assert "CHECKPOINT_SIGNATURE_INVALID" in check(files, a, b, keys)["problems"]


def test_rewrite_with_the_real_checkpoint_key_contradicts_the_witness(ledgers, tmp_path, keys):
    a, b, _, _ = ledgers
    _, files = signed_run(a, b, tmp_path, keys)
    rebuild_journal(a)
    rewrite_checkpoints(a, b, files[0], signer=keys["checkpoint"][0])
    report = check(files, a, b, keys)
    assert report["signed"] == 1  # every signature is valid ...
    assert "CHECKPOINT_CONTRADICTS_WITNESS" in report["problems"]  # ... yet the witness disagrees


def test_truncated_checkpoint_file_and_edited_signature(ledgers, tmp_path, keys):
    a, b, _, health = ledgers
    checkpointer, files = signed_run(a, b, tmp_path, keys)
    health("PULSE")
    checkpointer.take()
    lines = files[0].read_text(encoding="utf-8").splitlines()
    files[0].write_text(lines[0] + "\n", encoding="utf-8")
    assert "CHECKPOINT_MISSING_FROM_FILE" in check(files, a, b, keys)["problems"]
    entry = json.loads(lines[1])
    entry["signature"] = entry["signature"][:-4] + ("AAAA" if not entry["signature"].endswith("AAAA") else "BBBB")
    files[0].write_text(lines[0] + "\n" + json.dumps(entry) + "\n", encoding="utf-8")
    assert "CHECKPOINT_SIGNATURE_INVALID" in check(files, a, b, keys)["problems"]


def test_edited_or_missing_witness(ledgers, tmp_path, keys):
    a, b, _, _ = ledgers
    _, files = signed_run(a, b, tmp_path, keys)
    record = json.loads(files[1].read_text(encoding="utf-8"))
    record["checkpoint_digest"] = "0" * 64
    files[1].write_text(json.dumps(record) + "\n", encoding="utf-8")
    assert "WITNESS_SIGNATURE_INVALID" in check(files, a, b, keys)["problems"]
    files[1].unlink()
    assert "WITNESS_FILE_MISSING" in check(files, a, b, keys)["problems"]


def test_keys_are_generated_once_and_carry_no_ledger_data(tmp_path):
    private, public = generate(tmp_path, "k")
    with pytest.raises(FileExistsError):
        generate(tmp_path, "k")
    assert signing.key_id(load_public(public)).startswith("ed25519:")
    assert b"PRIVATE KEY" in private.read_bytes() and b"PRIVATE" not in public.read_bytes()


def test_signed_checkpoints_without_their_key_or_witness_are_not_verified(ledgers, tmp_path, keys):
    a, b, _, _ = ledgers
    _, files = signed_run(a, b, tmp_path, keys)
    no_key = check_checkpoints(files[0], a, b)
    assert no_key["status"] == "FAILED"
    assert {"SIGNING_KEY_MISSING", "WITNESS_MISSING"} <= set(no_key["problems"])
    no_witness = check_checkpoints(files[0], a, b, public_key=keys["checkpoint"][1])
    assert no_witness["status"] == "FAILED" and "WITNESS_MISSING" in no_witness["problems"]
