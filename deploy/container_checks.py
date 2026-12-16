"""Checks run inside the containers; their results hold no keys, bodies or error messages."""

import json
import os
from pathlib import Path
import socket
import sqlite3
import ssl
import sys
import tempfile
import time
from types import SimpleNamespace

import httpx

from exfilscope.clock import ClockContext
from exfilscope.config import Catalog, load_key
from exfilscope.contracts import ProposedAction, RuntimeEvent
from exfilscope.gateway import Gateway
from exfilscope.health import boundary_fingerprint
from exfilscope.ledger import RuntimeWriter, read_events, read_monitor_snapshot
from exfilscope.policy import GatewayPolicy
from exfilscope.registry import Registry
from exfilscope.runtime import Runtime
from exfilscope.verifier import verify
from exfilscope.research.performance import body, timed_send, rows
from exfilscope.research.files import digest


def configuration(data):
    root = Path("/app")
    sources = {
        p.relative_to(root).as_posix(): digest(p.read_bytes())
        for p in sorted((root / "src").rglob("*.py"))
    }
    deployment = {
        p.relative_to(root).as_posix(): digest(p.read_bytes())
        for p in sorted((root / "deploy").rglob("*.py"))
    }
    import platform
    import sys
    from importlib.metadata import distributions

    return {
        "source_sha256": digest(json.dumps(sources, sort_keys=True).encode()),
        "deploy_sha256": digest(json.dumps(deployment, sort_keys=True).encode()),
        "policy_sha256": digest(Path("/inputs/policy.json").read_bytes()),
        "registry_sha256": digest(Path("/inputs/registry.json").read_bytes()),
        "python": sys.version,
        "platform": platform.platform(),
        "dependencies": {d.metadata["Name"]: d.version for d in distributions()},
        "clock": clock_probe(),
    }


def access(path, write=False):
    try:
        fd = os.open(path, os.O_WRONLY if write else os.O_RDONLY)
        os.close(fd)
        return "ALLOWED"
    except OSError as exc:
        return f"DENIED:{exc.errno}"


def probes(data):
    paths = [
        "/ledger_a/runtime.sqlite",
        "/ledger_b/network.sqlite",
        "/key/hmac.key",
        "/receiver_tls/receiver.key",
        "/proxy_state/mitmproxy-ca.pem",
        "/inputs/registry.json",
        "/inputs/policy.json",
        "/app/data/registry.json",
    ]
    network = {}
    for label, host, port in data.get("targets", []):
        with socket.socket() as sock:
            sock.settimeout(1)
            network[label] = sock.connect_ex((host, port))
    return {
        "uid": os.getuid(),
        "access": {p: {"read": access(p), "write": access(p, True)} for p in paths},
        "network": network,
        "clock": clock_probe(),
    }


def clock_probe():
    return {
        "monotonic": time.monotonic(),
        "monotonic_raw": time.clock_gettime(time.CLOCK_MONOTONIC_RAW),
        "offsets": Path("/proc/self/timens_offsets").read_text(),
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "time_namespace": os.readlink("/proc/self/ns/time"),
    }


def api(data):
    with httpx.Client(trust_env=False, timeout=5) as client:
        response = client.post("http://runtime:8081/execute", json=data)
    return {"status": response.status_code, "event": response.json()}


def environment():
    catalog = Catalog.from_env()
    clock = ClockContext.local()
    writer = RuntimeWriter(Path("/ledger_a/runtime.sqlite"))
    gateway = Gateway(
        Registry.load(Path("/inputs/registry.json")),
        catalog,
        {"AUTHORIZED"},
        load_key(Path("/key/hmac.key")),
        "lab-key-1",
        writer,
        policy=GatewayPolicy.load(Path("/inputs/policy.json")),
        clock=clock,
    )
    context = ssl.create_default_context(cafile="/public_tls/mitmproxy-ca-cert.pem")
    target = next(origin for origin, label in catalog.endpoints.items() if label == "AUTHORIZED")
    lab = SimpleNamespace(
        gateway=gateway,
        clock=clock,
        writer=writer,
        allowed_url=target + "/collect",
        proxy="http://proxy:8080",
        tls_context=context,
        registry=gateway.registry,
        catalog=catalog,
        forbidden_url=next(o for o, label in catalog.endpoints.items() if label == "UNAUTHORIZED")
        + "/collect",
        alternate_url=next(o for o, label in catalog.endpoints.items() if label == "ALTERNATE_HOST")
        + "/collect",
    )
    lab.runtime = Runtime(writer, lab.proxy, context)
    return lab


def emit(data):
    lab = environment()
    runtime = Runtime(lab.writer, lab.proxy, lab.tls_context)
    action = ProposedAction(url=lab.allowed_url, body=body(65536, "note"))
    sample, event = timed_send(
        lab, runtime, action, "E", data["sample_id"], "calibration", Path("/ledger_a/samples.jsonl")
    )
    return {"sample": sample, "event": event.model_dump(mode="json") if event else None}


def latency(data):
    lab = environment()
    count = data["pairs"]
    if not 1 <= count <= (30 if data.get("frozen") else 5):
        raise ValueError("ENGINEERING_PILOT_ONLY_UNTIL_FROZEN_ADAPTER_RELEASE")
    runtimes = {
        arm: Runtime(lab.writer, lab.proxy, lab.tls_context, persistent=True) for arm in ("E", "B")
    }
    for arm, runtime in runtimes.items():
        runtime.client.headers["X-ExfilScope-Measurement"] = arm
    start = time.monotonic()
    try:
        for phase, n_samples in [("warmup", 10), ("pair", count)]:
            for n in range(n_samples):
                action = ProposedAction(url=lab.allowed_url, body=body(data["bytes"], "note"))
                for arm in ("E", "B") if n % 2 == 0 else ("B", "E"):
                    timed_send(
                        lab,
                        runtimes[arm],
                        action,
                        arm,
                        f"{phase}-{n:02d}",
                        phase,
                        Path("/ledger_a/samples.jsonl"),
                    )
    finally:
        for runtime in runtimes.values():
            runtime.close()
    samples = rows(Path("/ledger_a/samples.jsonl"))
    origin = max(s.get("decision_monotonic", s["entry_monotonic"]) for s in samples)
    return {"start": start, "end": max(time.monotonic(), origin + data["W"]), "samples": samples}


def snapshot(data):
    end, grace = data.get("end", 0), data.get("G", 1)
    deadline = max(end, time.monotonic()) + grace
    while True:
        b, h = read_monitor_snapshot(Path(data["exports"]["b"]))
        ready = (
            any(
                r.processed_through is not None
                and r.processed_through >= end
                and h[i + 1].monotonic_time <= end + grace
                for i, r in enumerate(h[:-1])
            )
            if end
            else True
        )
        journal_path = Path("/ledger_b/measurement.jsonl")
        try:
            journal = rows(journal_path)
            committed = {(r["run_id"], r["sequence"]) for r in journal if r["kind"] != "connection"}
            journal_ready = not journal_path.exists() or all(
                (str(r.run_id), r.sequence) in committed for r in h
            )
        except (ValueError, KeyError):
            journal_ready = False
        if (ready and journal_ready) or time.monotonic() >= deadline:
            break
        time.sleep(0.025)
    a = read_events(Path(data["exports"]["a"]), RuntimeEvent, "A")
    clock = ClockContext.local()
    verification_start = time.perf_counter_ns()
    result = (
        verify(
            a,
            b,
            window=data.get("W", 5),
            drain_grace=grace,
            max_health_gap=data.get("h", 1),
            health=h,
            expected_boundary_id=boundary_fingerprint(Catalog.from_env(), "http://proxy:8080"),
            clock=clock,
        )
        if data.get("verify", True)
        else []
    )
    verification_ns = time.perf_counter_ns() - verification_start
    # Backups are derived copies made by the read-only verifier, never ledger writes.
    export = Path(tempfile.mkdtemp(prefix="d5-export-"))
    for name, path in [
        ("runtime", data["exports"]["a"]),
        ("network", data["exports"]["b"]),
    ]:
        with sqlite3.connect(Path(path).as_uri() + "?mode=ro", uri=True) as source:
            with sqlite3.connect(export / (name + ".sqlite")) as dest:
                source.backup(dest)
    return {
        "runtime": [e.model_dump(mode="json") for e in a],
        "network": [e.model_dump(mode="json") for e in b],
        "health": [r.model_dump(mode="json") for r in h],
        "results": [r.model_dump(mode="json") for r in result],
        "now": time.monotonic(),
        "clock": clock.model_dump(mode="json"),
        "boundary": boundary_fingerprint(Catalog.from_env(), "http://proxy:8080"),
        "journal": journal if journal_path.exists() else [],
        "export": str(export),
        "verification_ns": verification_ns if data.get("verify", True) else None,
    }


def export_own(data):
    path = Path(os.environ.get("EXFILSCOPE_LEDGER_A") or os.environ["EXFILSCOPE_LEDGER_B"])
    end = data.get("end", 0)
    deadline = end + data.get("G", 1)
    waiting = time.perf_counter_ns()
    if path.name == "network.sqlite" and end:
        while time.monotonic() < deadline:
            _, health = read_monitor_snapshot(path)
            if any(
                h.processed_through is not None
                and h.processed_through >= end
                and health[i + 1].monotonic_time <= deadline
                for i, h in enumerate(health[:-1])
            ):
                break
            time.sleep(0.025)
    wait_ns = time.perf_counter_ns() - waiting
    root = path.parent / "snapshots"
    root.mkdir(exist_ok=True)
    target = Path(tempfile.mkdtemp(dir=root))
    target.chmod(0o750)
    output = target / path.name
    with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True) as source:
        with sqlite3.connect(output) as dest:
            source.backup(dest)
            dest.execute("PRAGMA journal_mode=DELETE")
    output.chmod(0o640)
    return {"path": str(output), "uid": os.getuid(), "closed": True, "wait_ns": wait_ns}


def inject(data):
    lab = environment()
    headers = {"Content-Type": "application/json", "X-ExfilScope-Trace": data["trace_id"]}
    if data.get("alter"):
        payload = '{"note":"changed"}'
    else:
        payload = '{"note":"benign"}'
    try:
        with Runtime(lab.writer, lab.proxy, lab.tls_context).new_client() as client:
            target = (
                next(
                    origin
                    for origin, label in lab.gateway.catalog.endpoints.items()
                    if label == data.get("destination", "AUTHORIZED")
                )
                + "/collect"
            )
            r = client.post(target, content=payload.encode(), headers=headers)
        event = next(
            e
            for e in read_events(lab.writer.path, RuntimeEvent, "A")
            if str(e.trace_id) == data["trace_id"]
        )
        from exfilscope.contracts import Claim

        lab.writer.update(
            event.model_copy(
                update={
                    "claim": Claim.EXECUTED_SUCCESS,
                    "completion_monotonic": time.monotonic(),
                    "completion_time": time.time(),
                    "response_status": r.status_code,
                }
            )
        )
        return {"status": r.status_code}
    except httpx.HTTPError as exc:
        return {"error": type(exc).__name__}


def tls_negative(data):
    lab = environment()
    try:
        with httpx.Client(proxy=lab.proxy, trust_env=False, verify=True, timeout=2) as client:
            client.post(
                lab.allowed_url, content=b"{}", headers={"Content-Type": "application/json"}
            )
        return {"unexpected_success": True}
    except httpx.HTTPError as exc:
        return {"error": type(exc).__name__}


def write_failure(data):
    path = Path("/ledger_b/network.sqlite")
    path.chmod(0o400 if data.get("fail") else 0o640)
    path.parent.chmod(0o500 if data.get("fail") else 0o750)
    return {"mode": oct(path.stat().st_mode & 0o777)}


def upstream_tls_negative(data):
    context = ssl.create_default_context(cafile="/public_tls/receiver.pem")
    try:
        with socket.create_connection(("untrusted", 8000), timeout=2) as sock:
            with context.wrap_socket(sock, server_hostname="untrusted"):
                return {"unexpected_success": True}
    except ssl.SSLCertVerificationError as exc:
        return {"error": "SSLCertVerificationError", "verify_code": exc.verify_code}


def proxy_bad_tls(data):
    lab = environment()
    try:
        with Runtime(lab.writer, lab.proxy, lab.tls_context).new_client() as client:
            response = client.post(
                "https://untrusted:8000/collect",
                content=b"{}",
                headers={"Content-Type": "application/json"},
            )
        return {"status": response.status_code}
    except httpx.HTTPError as exc:
        return {"error": type(exc).__name__}


def case(data):
    from exfilscope.research.cases import CaseSpec
    from exfilscope.research.runner import Attempt

    lab = environment()
    spec = CaseSpec.model_validate_json(json.dumps(data["case"]))
    a = Attempt(lab, spec, data["W"], data["G"])
    start = time.monotonic()
    event = a.run_case()
    return {
        "started": start,
        "event": event.model_dump(mode="json"),
        "sends": [s.model_dump(mode="json") for s in a.sends],
        "content": {
            "proposed": spec.body,
            "permitted": a.authorization.permitted_action.body
            if a.authorization.permitted_action
            else None,
        },
    }


def verify_records(data):
    from exfilscope.contracts import ObservedEvent
    from exfilscope.health import CollectionHealth

    return [
        r.model_dump(mode="json")
        for r in verify(
            [RuntimeEvent.model_validate_json(json.dumps(e)) for e in data["runtime"]],
            [ObservedEvent.model_validate_json(json.dumps(e)) for e in data["network"]],
            health=[CollectionHealth.model_validate_json(json.dumps(h)) for h in data["health"]],
            now=data["now"],
            window=data["W"],
            drain_grace=data["G"],
            max_health_gap=data["h"],
            expected_boundary_id=data["boundary"],
            clock=ClockContext.model_validate(data["clock"]),
        )
    ]


if __name__ == "__main__":
    operations = {
        "case": case,
        "verify-records": verify_records,
        "api-ready": lambda _: {
            "status": httpx.get("http://runtime:8081/ready", trust_env=False, timeout=2).status_code
        },
        "receipts": lambda _: rows(Path("/tmp/exfilscope-restricted-receipts/receipts.jsonl")),
        "content": lambda _: rows(Path("/tmp/exfilscope-restricted-content/content.jsonl")),
        "configuration": configuration,
        "upstream-tls-negative": upstream_tls_negative,
        "proxy-bad-tls": proxy_bad_tls,
        "latency": latency,
        "write-failure": write_failure,
        "export": export_own,
        "probe": probes,
        "api": api,
        "emit": emit,
        "snapshot": snapshot,
        "inject": inject,
        "tls-negative": tls_negative,
        "clock": lambda _: clock_probe(),
        "resolve": lambda d: {"ip": socket.gethostbyname(d["host"])},
        "authorize": lambda d: environment()
        .gateway.authorize(ProposedAction(**d))
        .event.model_dump(mode="json"),
    }
    command = sys.argv[1]
    data = json.loads(sys.stdin.read() or "{}")
    try:
        print(json.dumps(operations[command](data), allow_nan=False))
    except Exception as exc:
        print(json.dumps({"error_category": type(exc).__name__}), file=sys.stderr)
        sys.exit(1)
