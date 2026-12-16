"""Starts one uniquely named Docker stack and removes only its own volumes afterwards."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import time
from uuid import uuid4


class Stack:
    def __init__(
        self,
        output,
        protocol="http",
        *,
        measurement=False,
        registry=None,
        policy=None,
        receipts=False,
        content=False,
    ):
        self.root = Path(__file__).resolve().parents[1]
        self.output = Path(output).resolve()
        self.output.mkdir(parents=True, exist_ok=False)
        self.project = "exfilscope-d5-" + uuid4().hex[:12]
        self.protocol = protocol
        self.measurement = measurement
        self.env = dict(
            os.environ,
            EXFILSCOPE_CLOCK_DOMAIN_ID=str(uuid4()),
            EXFILSCOPE_SCHEME=protocol,
            EXFILSCOPE_MEASUREMENT="1" if measurement else "0",
            EXFILSCOPE_RESTRICTED_RECEIPTS="1" if receipts else "0",
            EXFILSCOPE_FULL_CONTENT="1" if content else "0",
            EXFILSCOPE_ENDPOINTS_JSON=json.dumps(
                {
                    f"{protocol}://authorized:8000": "AUTHORIZED",
                    (
                        f"{protocol}://authorized:8001"
                        if protocol == "https"
                        else f"{protocol}://unauthorized:8000"
                    ): "UNAUTHORIZED",
                    f"{protocol}://alternate:8000": "ALTERNATE_HOST",
                }
            ),
        )
        for name, path in [("REGISTRY", registry), ("POLICY", policy)]:
            if path:
                self.env[f"EXFILSCOPE_{name}_SOURCE"] = str(Path(path).resolve()).replace("\\", "/")
        self.base = ["docker", "compose", "-f", str(self.root / "compose.yaml"), "-p", self.project]
        (self.output / "stack.json").write_text(
            json.dumps(
                {
                    "project": self.project,
                    "protocol": protocol,
                    "measurement": measurement,
                    "clock_domain_id": self.env["EXFILSCOPE_CLOCK_DOMAIN_ID"],
                }
            ),
            encoding="utf-8",
        )

    def command(self, *args, timeout=120, input=None):
        result = subprocess.run(
            [*self.base, *args],
            cwd=self.root,
            env=self.env,
            input=input,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        with (self.output / "commands.log").open("a", encoding="utf-8") as log:
            log.write(json.dumps({"command": list(args), "returncode": result.returncode}) + "\n")
            log.write(result.stderr + "\n")
        if result.returncode:
            raise RuntimeError("CONTAINER_COMMAND_FAILED: " + " ".join(args[:2]))
        return result.stdout.strip()

    def rpc(self, service, operation, data=None, timeout=120):
        return json.loads(
            self.command(
                "exec",
                "-T",
                service,
                "python",
                "-m",
                "deploy.container_checks",
                operation,
                input=json.dumps(data or {}),
                timeout=timeout,
            )
        )

    def __enter__(self):
        if not shutil.which("docker"):
            raise RuntimeError("DOCKER_EXECUTABLE_UNAVAILABLE")
        try:
            self.command(
                "up",
                "-d",
                "runtime",
                "proxy",
                "authorized",
                "unauthorized",
                "untrusted",
                "alternate",
                "verifier",
                "agent",
                timeout=180,
            )
            end = time.monotonic() + 35
            while time.monotonic() < end:
                try:
                    if self.rpc("agent", "api-ready").get("status") == 404:
                        state = self.snapshot()
                        if len(state["health"]) >= 2 and state["health"][-1]["state"] == "HEALTHY":
                            return self
                        time.sleep(0.1)
                        continue
                except (RuntimeError, ValueError, subprocess.TimeoutExpired):
                    pass
                time.sleep(0.25)
            raise RuntimeError("CONTAINER_GATEWAY_NOT_READY")
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *_):
        try:
            restricted = self.output / "restricted"
            restricted.mkdir(exist_ok=True)
            for service, source, name in [
                ("runtime", "/key/hmac.key", "hmac.key"),
                ("proxy", "/proxy_state/mitmproxy-ca.pem", "proxy-ca.key"),
                ("authorized", "/receiver_tls/receiver.key", "receiver.key"),
            ]:
                identifier = self.command("ps", "-a", "-q", service)
                if identifier:
                    copied = subprocess.run(
                        ["docker", "cp", f"{identifier}:{source}", str(restricted / name)],
                        capture_output=True,
                    )
                    if copied.returncode == 0:
                        (restricted / name).chmod(0o600)
            logs = self.command("logs", "--no-color", "--tail", "100")
            (self.output / "services.log").write_text(logs, encoding="utf-8")
        finally:
            self.command(
                "--profile", "verify", "--profile", "agent", "down", "--volumes", timeout=90
            )

    def snapshot(self, end=0, parameters=None, output=None, *, verify=True):
        p = parameters or {"W": 5, "G": 1, "health_gap": 1}
        a = self.rpc("runtime", "export")
        try:
            b = self.rpc("proxy", "export", {"end": end, "G": p["G"]}, timeout=20)
        except RuntimeError:
            b = json.loads(
                self.command(
                    "run",
                    "--rm",
                    "-T",
                    "--no-deps",
                    "proxy",
                    "python",
                    "-m",
                    "deploy.container_checks",
                    "export",
                    input=json.dumps({"end": end, "G": p["G"]}),
                    timeout=20,
                )
            )
        snapshot = self.rpc(
            "verifier",
            "snapshot",
            {
                "end": end,
                "W": p["W"],
                "G": p["G"],
                "h": p["health_gap"],
                "exports": {"a": a["path"], "b": b["path"]},
                "verify": verify,
            },
            timeout=30,
        )
        snapshot["writer_wait_ns"] = b["wait_ns"]
        if output is not None:
            output = Path(output)
            for ledger, name in [("a", "runtime"), ("b", "network")]:
                target = output / "lab" / f"ledger_{ledger}"
                target.mkdir(parents=True, exist_ok=True)
                container = self.command("ps", "-q", "verifier")
                subprocess.run(
                    [
                        "docker",
                        "cp",
                        f"{container}:{snapshot['export']}/{name}.sqlite",
                        str(target / f"{name}.sqlite"),
                    ],
                    check=True,
                    capture_output=True,
                )
            (output / "measurement.jsonl").write_text(
                "".join(json.dumps(r) + "\n" for r in snapshot["journal"])
            )
        return snapshot
