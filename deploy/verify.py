"""Runs the verifier inside its container on read-only ledger copies."""

import time
import os
from pathlib import Path

from exfilscope.contracts import RuntimeEvent
from exfilscope.ledger import read_events, read_monitor_snapshot
from exfilscope.config import Catalog
from exfilscope.health import boundary_fingerprint
from exfilscope.verifier import verify

time.sleep(6)  # W=5 + G=1; committed confirmation must already precede the deadline.
events_a = read_events(Path("/ledger_a/runtime.sqlite"), RuntimeEvent, "A")
events_b, health = read_monitor_snapshot(Path("/ledger_b/network.sqlite"))
for result in verify(
    events_a,
    events_b,
    health=health,
    expected_boundary_id=boundary_fingerprint(
        Catalog.from_env(), os.environ["EXFILSCOPE_PROXY_IDENTITY"]
    ),
):
    print(result.model_dump_json())
