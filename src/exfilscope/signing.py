"""Ed25519 signatures for ledger checkpoints, and an independent witness that countersigns them.

A signed checkpoint binds both chain heads to the holder of the checkpoint key: rewriting a
checkpointed ledger, and the checkpoint file with it, now also needs that private key. The
witness keeps its own copy of every checkpoint digest, signed with a second key, in a file
the checkpoint writer does not keep; a checkpoint file that was rewritten, truncated or
replaced no longer agrees with it. Keys live outside the ledgers and outside Git, like the
HMAC key; verification needs only the public keys.

    python -m exfilscope.signing keygen <folder> <name>   # <name>.key (private), <name>.pub
"""

import argparse
import base64
import hashlib
import json
import os
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

WITNESS_SCHEMA = "witness-1.0"


def key_id(public: Ed25519PublicKey) -> str:
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "ed25519:" + hashlib.sha256(raw).hexdigest()[:16]


def generate(folder: Path, name: str) -> tuple[Path, Path]:
    """Write <name>.key (PKCS#8 PEM, owner-only where the OS allows) and <name>.pub."""
    folder.mkdir(parents=True, exist_ok=True)
    private_path, public_path = folder / f"{name}.key", folder / f"{name}.pub"
    if private_path.exists() or public_path.exists():
        raise FileExistsError("SIGNING_KEY_EXISTS")
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    descriptor = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(pem)
    public_path.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return private_path, public_path


def load_private(path: Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("NOT_AN_ED25519_KEY")
    return key


def load_public(path: Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("NOT_AN_ED25519_KEY")
    return key


def sign(key: Ed25519PrivateKey, digest: str) -> str:
    return base64.b64encode(key.sign(digest.encode("ascii"))).decode("ascii")


def valid(public: Ed25519PublicKey, digest: str, signature: str) -> bool:
    try:
        public.verify(base64.b64decode(signature, validate=True), digest.encode("ascii"))
        return True
    except (InvalidSignature, ValueError):
        return False


class Witness:
    """Countersigns each checkpoint digest into its own append-only JSON Lines file."""

    def __init__(self, key: Ed25519PrivateKey, out: Path):
        self.key, self.out, self.id = key, out, key_id(key.public_key())
        self.out.parent.mkdir(parents=True, exist_ok=True)

    def cosign(self, entry: dict) -> None:
        record = {"schema_version": WITNESS_SCHEMA, "sequence": entry["sequence"],
                  "checkpoint_digest": entry["digest"], "witness_key_id": self.id}
        record["witness_signature"] = sign(self.key, _witness_digest(record))
        with self.out.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, sort_keys=True) + "\n")
            stream.flush()
            os.fsync(stream.fileno())


def _witness_digest(record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "witness_signature"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"))
                          .encode("utf-8")).hexdigest()


def check_witness(path: Path, public: Ed25519PublicKey, checkpoints: dict[int, str]) -> dict:
    """Compare the witness file with the checkpoint digests by sequence."""
    problems, count = [], 0
    for count, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        try:
            record = json.loads(line)
            signed = record["witness_key_id"] == key_id(public) and valid(
                public, _witness_digest(record), record["witness_signature"])
            sequence, digest = record["sequence"], record["checkpoint_digest"]
        except (ValueError, KeyError, TypeError):
            problems.append("WITNESS_RECORD_INVALID")
            break
        if not signed:
            problems.append("WITNESS_SIGNATURE_INVALID")
        if sequence not in checkpoints:
            problems.append("CHECKPOINT_MISSING_FROM_FILE")
        elif checkpoints[sequence] != digest:
            problems.append("CHECKPOINT_CONTRADICTS_WITNESS")
    return {"status": "FAILED" if problems else "VERIFIED" if count else "ABSENT",
            "witnessed": count, "problems": sorted(set(problems))}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    g = sub.add_parser("keygen")
    g.add_argument("folder", type=Path)
    g.add_argument("name")
    args = parser.parse_args(argv)
    private, public = generate(args.folder, args.name)
    print(json.dumps({"private_key": str(private), "public_key": str(public),
                      "key_id": key_id(load_public(public))}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
