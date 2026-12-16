"""Entry point of the Docker deployment audit: python -m deploy.validate."""

import json
import shutil
import subprocess
import time
from pathlib import Path


def validate():
    if not shutil.which("docker"):
        return {"status": "UNVERIFIED", "reason": "DOCKER_EXECUTABLE_UNAVAILABLE"}
    try:
        ready = subprocess.run(["docker", "info"], capture_output=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return {"status": "UNVERIFIED", "reason": "DOCKER_DAEMON_UNAVAILABLE"}
    if ready.returncode:
        return {"status": "UNVERIFIED", "reason": "DOCKER_DAEMON_UNAVAILABLE"}
    from .audit import audit

    root = Path(__file__).resolve().parents[1]
    return audit(root / "artifacts" / f"docker-validation-{time.time_ns()}")


if __name__ == "__main__":
    print(json.dumps(validate(), indent=2))
