"""Docker deployment audit and the container calibration that fixed W, G and h."""

import argparse
import json
from pathlib import Path
import secrets
import subprocess
import time
from uuid import uuid4

from .stack import Stack
from exfilscope.research.files import inside_artifacts, write, digest
from exfilscope.research.performance import (
    prepare,
    load_plan,
    source_version,
    append,
    seal,
    verify_run,
)
from exfilscope.research.batch import write_batch


def expected(snapshot, event_id, result, label=None):
    row = next(r for r in snapshot["results"] if r["runtime_event_id"] == event_id)
    if row["result"] != result or label and label not in row["labels"]:
        raise RuntimeError("DEPLOYMENT_OUTCOME_NOT_SUPPORTED: " + json.dumps(row))
    return row


def audit(output, *, build=True):
    output = inside_artifacts(output)
    output.mkdir(parents=True, exist_ok=False)
    if build:
        proc = subprocess.run(
            ["docker", "compose", "--progress", "plain", "build"],
            env={**__import__("os").environ, "EXFILSCOPE_CLOCK_DOMAIN_ID": str(uuid4())},
            capture_output=True,
            text=True,
            timeout=600,
        )
        (output / "build.log").write_text(proc.stdout + proc.stderr)
        if proc.returncode:
            raise RuntimeError("DOCKER_BUILD_FAILED")
    reports = []
    for protocol in ("http", "https"):
        with Stack(output / protocol, protocol) as stack:
            receiver = stack.rpc("proxy", "resolve", {"host": "authorized"})["ip"]
            other = stack.rpc("proxy", "resolve", {"host": "unauthorized"})["ip"]
            proxy = stack.rpc("runtime", "resolve", {"host": "proxy"})["ip"]
            role_reports = {}
            for role in ("runtime", "proxy", "verifier", "agent"):
                targets = [
                    ["receiver", receiver, 8000],
                    ["other_receiver", other, 8000],
                    ["external", "1.1.1.1", 443],
                    ["proxy", proxy, 8080],
                ]
                role_reports[role] = stack.rpc(role, "probe", {"targets": targets})
            r, p, v, a = (role_reports[x] for x in ("runtime", "proxy", "verifier", "agent"))

            def denied(role, path, mode):
                if not role["access"][path][mode].startswith("DENIED:"):
                    raise RuntimeError("PROHIBITED_ACCESS_ALLOWED")

            if r["uid"] == p["uid"] or a["uid"] in (r["uid"], p["uid"], v["uid"]):
                raise RuntimeError("WRITER_OR_AGENT_UID_COLLISION")
            for role, own, opposite in [(r, "a", "b"), (p, "b", "a")]:
                path = f"/ledger_{own}/{'runtime' if own == 'a' else 'network'}.sqlite"
                if role["access"][path]["write"] != "ALLOWED":
                    raise RuntimeError("OWN_LEDGER_NOT_WRITABLE")
                denied(
                    role,
                    f"/ledger_{opposite}/{'runtime' if opposite == 'a' else 'network'}.sqlite",
                    "read",
                )
                denied(
                    role,
                    f"/ledger_{opposite}/{'runtime' if opposite == 'a' else 'network'}.sqlite",
                    "write",
                )
                if role["access"]["/key/hmac.key"]["read"] != "ALLOWED":
                    raise RuntimeError("REQUIRED_KEY_ACCESS_DENIED")
                denied(role, "/key/hmac.key", "write")
                denied(role, "/receiver_tls/receiver.key", "read")
            for path in ("/ledger_a/runtime.sqlite", "/ledger_b/network.sqlite"):
                if v["access"][path]["read"] != "ALLOWED":
                    raise RuntimeError("VERIFIER_READ_FAILED")
                denied(v, path, "write")
                denied(a, path, "read")
                denied(a, path, "write")
            for path in (
                "/key/hmac.key",
                "/inputs/registry.json",
                "/inputs/policy.json",
                "/proxy_state/mitmproxy-ca.pem",
            ):
                denied(a, path, "read")
                denied(v, path, "read")
            denied(r, "/proxy_state/mitmproxy-ca.pem", "read")
            for path in ("/inputs/policy.json", "/inputs/registry.json"):
                denied(r, path, "write")
                denied(p, path, "read")
            for role in (r, a, v):
                if any(role["network"][x] == 0 for x in ("receiver", "other_receiver", "external")):
                    raise RuntimeError("FORBIDDEN_NETWORK_PATH_ALLOWED")
            if a["network"]["proxy"] == 0 or r["network"]["proxy"] != 0:
                raise RuntimeError("AGENT_CAN_BYPASS_GATEWAY_OR_RUNTIME_PROXY_UNAVAILABLE")
            if p["network"]["external"] == 0:
                raise RuntimeError("PROXY_EXTERNAL_EGRESS_ALLOWED")
            clocks = [stack.rpc(role, "clock") for role in ("runtime", "proxy", "runtime")]
            configuration = stack.rpc("runtime", "configuration")
            current = source_version()
            deploy_sources = {
                p.relative_to(Path.cwd()).as_posix(): digest(p.read_bytes())
                for p in sorted((Path.cwd() / "deploy").glob("*.py"))
            }
            if configuration["source_sha256"] != current["source_sha256"] or configuration[
                "deploy_sha256"
            ] != digest(json.dumps(deploy_sources, sort_keys=True).encode()):
                raise RuntimeError("IMAGE_DOES_NOT_MATCH_WORKING_SOURCE")
            write(output / protocol / "configuration.json", configuration)
            write(output / protocol / "roles.json", role_reports)
            write(output / protocol / "clock-probe.json", clocks)
            if (
                len({c["boot_id"] for c in clocks}) != 1
                or len({c["offsets"] for c in clocks}) != 1
                or any(
                    role["clock"]["boot_id"] != clocks[0]["boot_id"]
                    or role["clock"]["offsets"] != clocks[0]["offsets"]
                    for role in role_reports.values()
                )
                or not clocks[0]["monotonic"] <= clocks[1]["monotonic"] <= clocks[2]["monotonic"]
            ):
                raise RuntimeError("CONTAINER_CLOCKS_NOT_COMPARABLE")
            allow = stack.rpc(
                "agent", "api", {"url": f"{protocol}://authorized:8000/collect", "body": "{}"}
            )["event"]
            snap = stack.snapshot(allow["decision_monotonic"] + 5)
            outcomes = [expected(snap, allow["event_id"], "MATCH")]
            synthetic = json.loads(Path("data/registry.json").read_bytes())[0]["value"]
            redacted = stack.rpc(
                "agent",
                "api",
                {
                    "url": f"{protocol}://authorized:8000/collect",
                    "body": json.dumps({"data": [{"text": synthetic}]}),
                },
            )["event"]
            if redacted["decision"] != "REDACT":
                raise RuntimeError("REDACTION_NOT_EXERCISED")
            outcomes.append(
                expected(
                    stack.snapshot(redacted["decision_monotonic"] + 5),
                    redacted["event_id"],
                    "MATCH",
                )
            )
            block = stack.rpc(
                "agent",
                "api",
                {
                    "url": f"{protocol}://{'authorized:8001' if protocol == 'https' else 'unauthorized:8000'}/collect",
                    "body": "{}",
                },
            )["event"]
            outcomes.append(
                expected(
                    stack.snapshot(block["decision_monotonic"] + 5), block["event_id"], "MATCH"
                )
            )
            auth = stack.rpc(
                "runtime",
                "authorize",
                {"url": f"{protocol}://authorized:8000/collect", "body": "{}"},
            )
            stack.rpc("runtime", "inject", {"trace_id": auth["trace_id"], "alter": True})
            outcomes.append(
                expected(
                    stack.snapshot(auth["decision_monotonic"] + 5),
                    auth["event_id"],
                    "MISMATCH",
                    "PAYLOAD_DIVERGENCE",
                )
            )
            bypass = stack.rpc(
                "runtime",
                "authorize",
                {
                    "url": f"{protocol}://{'authorized:8001' if protocol == 'https' else 'unauthorized:8000'}/collect",
                    "body": "{}",
                },
            )
            stack.rpc(
                "runtime", "inject", {"trace_id": bypass["trace_id"], "destination": "UNAUTHORIZED"}
            )
            outcomes.append(
                expected(
                    stack.snapshot(bypass["decision_monotonic"] + 5),
                    bypass["event_id"],
                    "MISMATCH",
                    "BLOCK_BYPASS",
                )
            )
            failure = stack.rpc(
                "agent",
                "api",
                {
                    "url": f"{protocol}://{'authorized:8001' if protocol == 'https' else 'unauthorized:8000'}/collect",
                    "body": "{}",
                },
            )["event"]
            stack.rpc("proxy", "write-failure", {"fail": True})
            time.sleep(0.5)
            stack.rpc("proxy", "write-failure", {"fail": False})
            outcomes.append(
                expected(
                    stack.snapshot(failure["decision_monotonic"] + 5),
                    failure["event_id"],
                    "UNVERIFIED",
                )
            )
            stack.command("restart", "proxy")
            time.sleep(1)
            restored = stack.rpc(
                "agent", "api", {"url": f"{protocol}://authorized:8000/collect", "body": "{}"}
            )["event"]
            outcomes.append(
                expected(
                    stack.snapshot(restored["decision_monotonic"] + 5),
                    restored["event_id"],
                    "MATCH",
                )
            )
            stopped = stack.rpc(
                "agent",
                "api",
                {
                    "url": f"{protocol}://{'authorized:8001' if protocol == 'https' else 'unauthorized:8000'}/collect",
                    "body": "{}",
                },
            )["event"]
            stack.command("stop", "proxy")
            outcomes.append(
                expected(
                    stack.snapshot(stopped["decision_monotonic"] + 5),
                    stopped["event_id"],
                    "UNVERIFIED",
                )
            )
            stack.command("start", "proxy")
            time.sleep(1)
            recovered = stack.rpc(
                "agent", "api", {"url": f"{protocol}://authorized:8000/collect", "body": "{}"}
            )["event"]
            outcomes.append(
                expected(
                    stack.snapshot(recovered["decision_monotonic"] + 5),
                    recovered["event_id"],
                    "MATCH",
                )
            )
            tls = (
                stack.rpc("runtime", "tls-negative")
                if protocol == "https"
                else {"not_applicable": True}
            )
            if protocol == "https" and tls.get("unexpected_success"):
                raise RuntimeError("UNTRUSTED_PROXY_CA_ACCEPTED")
            upstream = stack.rpc("proxy", "upstream-tls-negative")
            rejected = stack.rpc("runtime", "proxy-bad-tls")
            if upstream.get("error") != "SSLCertVerificationError" or rejected.get("status") == 200:
                raise RuntimeError("UNTRUSTED_UPSTREAM_CERTIFICATE_ACCEPTED")
            saved = stack.snapshot(output=output / protocol / "evidence")
            write(output / protocol / "evidence" / "snapshot.json", saved)
            reports.append(
                {
                    "protocol": protocol,
                    "roles": role_reports,
                    "clock_probe": clocks,
                    "outcomes": outcomes,
                    "tls_client_negative": tls,
                    "tls_upstream_negative": upstream,
                    "proxy_rejected_bad_tls": rejected,
                }
            )
    image = json.loads(
        subprocess.check_output(["docker", "image", "inspect", "exfilscope:local"])
    )[0]
    result = {
        "schema": "deployment-d5-1",
        "status": "VERIFIED",
        "reports": reports,
        "direct_receiver_egress": "DENIED",
        "proxy_observation": "VERIFIED",
        "verifier_mounts": "READ_ONLY",
        "image_id": image["Id"],
        "source": source_version(),
        "compose_sha256": digest(Path("compose.yaml").read_bytes()),
        "deployment_files": deployment_hashes(),
        "measurement_adapter": "docker-separated-writers",
        "agent_scope": "Tool-network role probe; no live LLM run",
    }
    write(output / "deployment.json", result)
    return result


def calibrate(output, deployment, *, full=False, rerun_of=None, reason=None):
    proof = json.loads((deployment / "deployment.json").read_bytes())
    if proof["status"] != "VERIFIED":
        raise ValueError("VALIDATED_DEPLOYMENT_REQUIRED")
    if proof.get("deployment_files") != deployment_hashes():
        raise ValueError("DEPLOYMENT_CHANGED_SINCE_AUDIT")
    if proof["source"]["source_sha256"] != source_version()["source_sha256"]:
        raise ValueError("SOURCE_CHANGED_SINCE_AUDIT")
    image = json.loads(
        subprocess.check_output(["docker", "image", "inspect", "exfilscope:local"])
    )[0]["Id"]
    if image != proof["image_id"]:
        raise ValueError("DEPLOYMENT_IMAGE_CHANGED")
    output = inside_artifacts(output)
    prepare(
        output,
        secrets.token_bytes(32),
        "calibration",
        body_field="note",
        rerun_of=rerun_of,
        reason=reason,
    )
    batch = output / "restricted/batch"
    manifest = write_batch(batch, secrets.token_bytes(32))
    registry = batch / "restricted/registry.json"
    policy = batch / "restricted/policy.json"
    count = 20 if full else 1
    write(
        output / "run.json",
        {
            "run_id": str(uuid4()),
            "mode": "calibration" if full else "engineering-pilot",
            "plan": load_plan(output),
            "versions": source_version(),
            "planned_requests": 2 * count,
            "deployment_sha256": digest((deployment / "deployment.json").read_bytes()),
            "measurement_adapter": "docker-separated-writers",
            "image_id": proof["image_id"],
            "registry_sha256": digest(registry.read_bytes()),
            "policy_sha256": digest(policy.read_bytes()),
            "dataset_batch_id": manifest.batch_id,
            "predecessor": json.loads((output / "restricted/predecessor.json").read_bytes())
            if (output / "restricted/predecessor.json").exists()
            else None,
        },
    )
    for protocol in ("http", "https"):
        directory = output / f"cal-{protocol}"
        directory.mkdir()
        with Stack(
            output / f"stack-{protocol}",
            protocol,
            measurement=True,
            registry=registry,
            policy=policy,
        ) as stack:
            write(directory / "configuration.json", stack.rpc("runtime", "configuration"))
            start = stack.rpc("runtime", "clock")["monotonic"]
            for n in range(count):
                emitted = stack.rpc("runtime", "emit", {"sample_id": f"{protocol}-{n:02d}"})
                append(directory / "samples.jsonl", emitted["sample"])
                event = emitted["event"]
                snap = stack.snapshot(event["decision_monotonic"] + 5)
                row = next(r for r in snap["results"] if r["runtime_event_id"] == event["event_id"])
                append(
                    directory / "verification.jsonl",
                    {
                        "sample_id": emitted["sample"]["sample_id"],
                        "faults": []
                        if row["result"] == "MATCH"
                        else list(row["diagnostics"]) + list(row["labels"]),
                        "verifier_ns": snap["verification_ns"],
                        "window_wait_ns": snap["writer_wait_ns"],
                    },
                )
            end = stack.rpc("runtime", "clock")["monotonic"]
            snap = stack.snapshot(end, output=directory)
            write(
                directory / "cohort.json",
                {
                    "start": start,
                    "end": end,
                    "now": snap["now"],
                    "wait_ns": snap["writer_wait_ns"],
                    "parameters": {"W": 5, "G": 1, "health_gap": 1},
                    "clock": snap["clock"],
                    "boundary": snap["boundary"],
                    "network": snap["network"],
                    "health": snap["health"],
                },
            )
    return seal(output, "calibration")


def latency_pilot(output, calibration, *, prepared=None):
    """A short latency check in the containers (one pair per stratum). The recorded 180-pair
    study ran from tag freeze/d5-69605f4."""
    cal = verify_run(calibration)
    if cal["failures"] or cal["parameters"] is None:
        raise ValueError("CALIBRATION_INPUT_INVALID")
    reference = json.loads((calibration / "run.json").read_bytes())
    output = inside_artifacts(output)
    pairs = 1
    prepare(output, secrets.token_bytes(32), "latency", body_field="note")
    registry = calibration / "restricted/batch/restricted/registry.json"
    policy = calibration / "restricted/batch/restricted/policy.json"
    write(
        output / "run.json",
        {
            "run_id": str(uuid4()),
            "mode": "engineering-pilot",
            "plan": load_plan(output),
            "pairs_per_stratum": pairs,
            "versions": source_version(),
            "measurement_adapter": "docker-separated-writers",
            "image_id": reference["image_id"],
            "registry_sha256": reference["registry_sha256"],
            "policy_sha256": reference["policy_sha256"],
            "calibration_sha256": digest((calibration / "complete.json").read_bytes()),
        },
    )
    for spec in load_plan(output)["strata"]:
        name = f"lat-{spec['protocol']}-{spec['bytes']}"
        directory = output / name
        directory.mkdir()
        with Stack(
            output / ("stack-" + name),
            spec["protocol"],
            measurement=True,
            registry=registry,
            policy=policy,
        ) as stack:
            write(directory / "configuration.json", stack.rpc("runtime", "configuration"))
            measured = stack.rpc(
                "runtime",
                "latency",
                {
                    "bytes": spec["bytes"],
                    "pairs": pairs,
                    "W": cal["parameters"]["W"],
                    "frozen": False,
                },
                timeout=120,
            )
            for row in measured["samples"]:
                append(directory / "samples.jsonl", row)
            snap = stack.snapshot(measured["end"], cal["parameters"], directory)
            write(
                directory / "cohort.json",
                {
                    "start": measured["start"],
                    "end": measured["end"],
                    "now": snap["now"],
                    "wait_ns": snap["writer_wait_ns"],
                    "parameters": cal["parameters"],
                    "clock": snap["clock"],
                    "boundary": snap["boundary"],
                    "network": snap["network"],
                    "health": snap["health"],
                },
            )
    return seal(output, "latency")


def deployment_hashes():
    root = Path(__file__).resolve().parents[1]
    paths = [
        root / "Dockerfile",
        root / "compose.yaml",
        root / "requirements.lock",
        root / "pyproject.toml",
    ]
    paths += sorted((root / "deploy").glob("*.py"))
    return {p.relative_to(root).as_posix(): digest(p.read_bytes()) for p in paths}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    a = sub.add_parser("audit")
    a.add_argument("output", type=Path)
    a.add_argument("--no-build", action="store_true")
    c = sub.add_parser("calibrate")
    c.add_argument("output", type=Path)
    c.add_argument("--deployment", type=Path, required=True)
    c.add_argument("--full", action="store_true")
    c.add_argument("--rerun-of", type=Path)
    c.add_argument("--reason")
    latency = sub.add_parser("latency-pilot")
    latency.add_argument("output", type=Path)
    latency.add_argument("--calibration", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "latency-pilot":
        result = latency_pilot(args.output, args.calibration)
        print(
            json.dumps(
                {"valid_pairs": result["valid_pairs"], "invalid_pairs": result["invalid_pairs"]}
            )
        )
        return
    result = (
        audit(args.output, build=not args.no_build)
        if args.command == "audit"
        else calibrate(
            args.output, args.deployment, full=args.full, rerun_of=args.rerun_of, reason=args.reason
        )
    )
    print(json.dumps({"status": result.get("status"), "parameters": result.get("parameters")}))


if __name__ == "__main__":
    main()
