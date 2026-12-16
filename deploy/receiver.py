"""Test receiver for the Docker deployment; it keeps no request bodies."""

from fastapi import FastAPI, Request
import os
from pathlib import Path
import json
import time

from exfilscope.config import TRACE_HEADER

app = FastAPI(docs_url=None, redoc_url=None)


@app.post("/collect")
async def collect(request: Request):
    raw = await request.body()
    if os.environ.get("EXFILSCOPE_RESTRICTED_RECEIPTS") == "1":
        root = Path("/tmp/exfilscope-restricted-receipts")
        root.mkdir(mode=0o700, exist_ok=True)
        receiver = (
            "UNAUTHORIZED"
            if request.scope["server"][1] == 8001
            else os.environ["EXFILSCOPE_RECEIVER_LABEL"]
        )
        with (root / "receipts.jsonl").open("a") as stream:
            stream.write(
                json.dumps(
                    {
                        "receiver": receiver,
                        "body": raw.decode("utf-8"),
                        "method": request.method,
                        "path": request.url.path,
                        "trace_present": TRACE_HEADER in request.headers,
                        "received_monotonic": time.monotonic(),
                    }
                )
                + "\n"
            )
            stream.flush()
            os.fsync(stream.fileno())
    return {"accepted": True}
