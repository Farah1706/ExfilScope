"""Small helpers for writing research outputs once, inside the project's artifacts folder."""

import hashlib
import json
from pathlib import Path


def encoded(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode()


def digest(value):
    return hashlib.sha256(value).hexdigest()


def write(path, value):
    """Write ``value`` as JSON to a new file; an existing file is never overwritten."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(encoded(value))


def inside_artifacts(path):
    path = Path(path).resolve()
    artifacts = Path(__file__).resolve().parents[3] / "artifacts"
    if not path.is_relative_to(artifacts) or path == artifacts:
        raise ValueError("OUTPUT_MUST_BE_INSIDE_ARTIFACTS")
    return path
