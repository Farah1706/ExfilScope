"""Starts the test receiver with its own TLS certificate and persistent connections."""

import os
import subprocess
import sys
import uvicorn

tls = (
    {"ssl_certfile": "/receiver_tls/receiver.pem", "ssl_keyfile": "/receiver_tls/receiver.key"}
    if os.environ.get("EXFILSCOPE_SCHEME") == "https"
    else {}
)
if os.environ.get("EXFILSCOPE_BAD_CERT") == "1":
    tls = {
        "ssl_certfile": "/receiver_tls/untrusted.pem",
        "ssl_keyfile": "/receiver_tls/untrusted.key",
    }
if os.environ.get("EXFILSCOPE_ALT_PORT") == "1":
    args = [
        sys.executable,
        "-m",
        "uvicorn",
        "deploy.receiver:app",
        "--host",
        "0.0.0.0",
        "--port",
        "8001",
        "--no-access-log",
        "--log-level",
        "error",
    ]
    if tls:
        args += ["--ssl-certfile", tls["ssl_certfile"], "--ssl-keyfile", tls["ssl_keyfile"]]
    subprocess.Popen(args)
uvicorn.run(
    "deploy.receiver:app", host="0.0.0.0", port=8000, access_log=False, log_level="error", **tls
)
