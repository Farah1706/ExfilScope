"""Start the monitor (mitmdump with the ExfilScope addon) inside the proxy container."""

import os

addon = "/app/src/exfilscope/proxy_addon.py"
if os.environ.get("EXFILSCOPE_MEASUREMENT") == "1":
    addon = "/app/src/exfilscope/research/measurement_addon.py"
    os.environ["EXFILSCOPE_MEASUREMENT_JOURNAL"] = "/ledger_b/measurement.jsonl"
os.execvp(
    "mitmdump",
    [
        "mitmdump",
        "-q",
        "--listen-host",
        "0.0.0.0",
        "--listen-port",
        "8080",
        "-s",
        addon,
        "--set",
        "confdir=/proxy_state",
        "--set",
        "flow_detail=0",
        "--set",
        "termlog_verbosity=error",
        "--set",
        "connection_strategy=lazy",
        "--set",
        "body_size_limit=64k",
        "--set",
        "ssl_verify_upstream_trusted_ca=/public_tls/receiver.pem",
    ],
)
