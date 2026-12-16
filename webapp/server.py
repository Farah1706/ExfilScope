"""Local control service: static UI, read-only evidence API and a fixed set of run operations.

Bound to 127.0.0.1 only. Every /api route needs the session cookie issued in exchange for
the launch token, every state-changing route also needs a same-origin request with the
``X-ExfilScope`` header, and every JSON body is checked against the protected-value
registry before it leaves the process.
"""

import argparse
import asyncio
from contextlib import asynccontextmanager
import hmac
import json
import os
import re
import secrets
import subprocess
import sys
import time

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import ValidationError
import uvicorn

from .incidents import TITLES, export_csv, load_catalog
from exfilscope.registry import Registry

from . import dataset, readiness, research, tamper
from .context import load_context, snapshot_contexts
from .contracts import RUN_ID, STAGES, RunRequest
from .evidence import read_run_context, read_run_integrity
from .icons import ICONS
from .interpret import incident_view, shown_origin, summary
from .interpret import title as title_of
from .paths import ROOT, SNAPSHOTS, STATIC
from .runs import Busy, NotOwner, RunManager, runner_environment
from .scenarios import (GROUPS, MANUAL_ID, MANUAL_LOCATIONS, MANUAL_SHORT, MORE_VARIANTS_NOTE,
                        SCENARIOS, SITUATIONS, describe, describe_manual)

COLLECTION = re.compile(r"^(snapshot:(qwen3-live|engineering-faults)|run:run-[0-9]{8}-[0-9]{6}-"
                        r"[0-9a-f]{8})$")
COOKIE = "exfilscope_session"
# Case types shown in the case browser. A type describes how a case was produced; it never
# merges collections, which stay separate and are counted only one at a time.
CASE_TYPES = {"live": "The AI (Qwen3)", "stub": "A fixed request (no AI)",
              "lab": "The test harness", "fault": "Deliberate fault",
              "manual": "Your own test", "disguise": "Disguised secret"}
# Scenario Lab situation for each recorded snapshot case (payload subtypes by decision).
SNAPSHOT_SCENARIO = {"allow": "routine-submission", "redact": "confidential-request",
                     "block": "prohibited-transfer", "block_bypass": "transmission-after-rejection",
                     "destination_divergence": "unexpected-destination",
                     "no_observation": "missing-observation",
                     ("payload_divergence", "ALLOW"): "modified-after-approval",
                     ("payload_divergence", "REDACT"): "redaction-reversed"}
# Display titles of the committed snapshots (the snapshot files themselves are unchanged).
SNAPSHOT_TITLES = {"qwen3-live": "Saved AI run (Qwen3)",
                   "engineering-faults": "Saved test-harness run"}
SESSION_IDLE_SECONDS = 8 * 3600
MAX_SESSIONS = 16
MAX_BODY_BYTES = 16 * 1024
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; "
       "frame-ancestors 'none'; form-action 'self'")
# Bundled OFL fonts (webapp/static/fonts): family, file, weight range.
FONTS = (("Inter", "InterVariable.woff2", "100 900"),
         ("JetBrains Mono", "JetBrainsMono-Regular.woff2", "400"),
         ("JetBrains Mono", "JetBrainsMono-Medium.woff2", "500"),
         ("JetBrains Mono", "JetBrainsMono-SemiBold.woff2", "600 900"))


def create_app(*, token: str, port: int, manager: RunManager | None = None,
               registry: Registry | None = None) -> FastAPI:
    manager = manager or RunManager()

    @asynccontextmanager
    async def lifespan(_app):
        yield
        manager.shutdown()  # stop a run still owned by this service

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    manager.recover()
    registry = registry or Registry.load(ROOT / "data/registry.json")
    # session value -> last use (monotonic). Bounded, idle-expiring, never persisted.
    sessions: dict[str, float] = {}
    launch = {"token": token, "used": False}
    cookie = f"{COOKIE}_{port}"  # cookies are not port-isolated; keep instances apart
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    origins = {f"http://{h}" for h in hosts}
    app.state.manager = manager
    app.state.cookie = cookie

    def session_valid(value: str | None) -> bool:
        now = time.monotonic()
        for stale in [s for s, last in sessions.items() if now - last > SESSION_IDLE_SECONDS]:
            del sessions[stale]
        if value not in sessions:
            return False
        sessions[value] = now
        return True

    def respond(data, status=200) -> Response:
        body = json.dumps(data, separators=(",", ":"))
        if registry.contains(body):
            # Defence in depth: never let a registered value reach the browser.
            body, status = json.dumps({"error": "RESPONSE_WITHHELD"}), 500
        return Response(body, status_code=status, media_type="application/json")

    def error(code: str, status: int) -> Response:
        return respond({"error": code}, status)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if request.headers.get("host") not in hosts:
            return JSONResponse({"error": "HOST_NOT_ALLOWED"}, status_code=421)
        path = request.url.path
        if path.startswith("/api/"):
            mutating = request.method not in ("GET", "HEAD")
            if mutating and (request.headers.get("origin") not in origins
                             or request.headers.get("x-exfilscope") != "1"):
                return JSONResponse({"error": "CROSS_ORIGIN_REJECTED"}, status_code=403)
            if mutating:
                length = request.headers.get("content-length")
                if length is None or not length.isdigit():
                    return JSONResponse({"error": "LENGTH_REQUIRED"}, status_code=411)
                if int(length) > MAX_BODY_BYTES:
                    return JSONResponse({"error": "REQUEST_TOO_LARGE"}, status_code=413)
            # Only the bootstrap exchange itself is reachable without a session.
            bootstrap = path == "/api/session" and request.method == "POST"
            if not bootstrap and not session_valid(request.cookies.get(cookie)):
                code = "SESSION_EXPIRED_OR_STALE" if request.cookies.get(cookie) \
                    else "SESSION_REQUIRED"
                return JSONResponse({"error": code}, status_code=401)
        response = await call_next(request)
        response.headers.update({"Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff",
                                 "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
                                 "Cross-Origin-Opener-Policy": "same-origin",
                                 "X-Frame-Options": "DENY"})
        return response

    # ---- shell -------------------------------------------------------------------------
    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html", media_type="text/html")

    @app.get("/fonts.css")
    def fonts():
        """@font-face rules: the bundled file first, then an installed copy; the CSS stacks
        fall back to system fonts. Nothing is requested from another host."""
        rules = []
        for family, name, weight in FONTS:
            sources = [f'local("{family}")']
            if (STATIC / "fonts" / name).is_file():
                sources.insert(0, f'url("/static/fonts/{name}") format("woff2")')
            rules.append(f'@font-face {{ font-family: "{family}"; font-style: normal; '
                         f'font-weight: {weight}; font-display: swap; src: {", ".join(sources)}; }}')
        return Response("\n".join(rules), media_type="text/css")

    @app.get("/healthz")
    def healthz():
        return respond({"ok": True, "service": "exfilscope-platform",
                        "run_owner": manager.owner})

    @app.get("/icons.json")
    def icons():
        return respond(ICONS)

    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.post("/api/session")
    async def session(request: Request):
        try:
            supplied = (await request.json()).get("token", "")
        except (ValueError, AttributeError):
            supplied = ""
        if not isinstance(supplied, str) or not hmac.compare_digest(supplied, launch["token"]):
            return error("INVALID_LAUNCH_TOKEN", 401)
        # Single use: the link may persist in browser history or a process command line,
        # so it must not open a second session later.
        if launch["used"]:
            return error("LAUNCH_LINK_ALREADY_USED", 401)
        launch["used"] = True
        value = secrets.token_urlsafe(32)
        while len(sessions) >= MAX_SESSIONS:
            del sessions[min(sessions, key=sessions.get)]
        sessions[value] = time.monotonic()
        response = respond({"ok": True})
        response.set_cookie(cookie, value, httponly=True, samesite="strict", path="/",
                            max_age=SESSION_IDLE_SECONDS)
        return response

    @app.get("/api/session")
    def session_state():
        return respond({"ok": True})

    # ---- read-only views ---------------------------------------------------------------
    @app.get("/api/status")
    def status():
        state = readiness.check()
        active = manager.active
        state["active_run"] = active["run_id"] if active else None
        # False when another ExfilScope service owns the runs folder: evidence is
        # viewable here, but runs can only be started in that service.
        state["run_owner"] = manager.owner
        return respond(state)

    @app.get("/api/scenarios")
    def scenarios():
        return respond({"scenarios": [describe(s) for s in SCENARIOS],
                        "groups": [{"id": g, "title": t, "note": n} for g, t, n in GROUPS],
                        "more_variants_note": MORE_VARIANTS_NOTE,
                        "manual": describe_manual(),
                        "stages": [{"id": s, "label": label} for s, label in STAGES]})

    @app.get("/api/research")
    def research_records():
        return respond(research.records())

    @app.get("/api/attacks")
    def attack_cases():
        """E2's 64 published attacks and what happened to each (webapp/e2_attacks.json)."""
        try:
            return respond(json.loads((ROOT / "webapp" / "e2_attacks.json").read_text(encoding="utf-8")))
        except (OSError, ValueError):
            return error("ATTACKS_UNAVAILABLE", 404)

    def collection(identifier: str):
        if not COLLECTION.fullmatch(identifier):
            raise KeyError("INVALID_COLLECTION")
        kind, name = identifier.split(":", 1)
        if kind == "snapshot":
            catalog, _ = load_catalog(SNAPSHOTS)
            if name not in catalog:
                raise KeyError("SNAPSHOT_REJECTED_OR_MISSING")
            bundle = catalog[name]
            return {"id": identifier, "kind": "historical", "title": SNAPSHOT_TITLES.get(name, TITLES[name]),
                    "source": "Committed engineering snapshot (read-only)",
                    "source_hashes": bundle.source_hashes, "integrity": None}, bundle.incidents, None
        snapshot = manager.snapshot(name)
        record = manager.get(name)
        try:
            integrity = read_run_integrity(manager.path(name) / "export")
            integrity = integrity.model_dump(mode="json") if integrity else None
        except ValueError:
            # A record that fails its manifest hash is reported, never shown as verified.
            integrity = {"status": "UNREADABLE"}
        return {"id": identifier, "kind": "platform-run", "title": record["scenario_title"],
                "source": f"Platform run {name} ({record['mode']} mode)",
                "run": {k: record[k] for k in ("run_id", "mode", "protocol", "claim_mode",
                                               "created", "scenario_id", "origin")},
                "source_hashes": snapshot.source_hashes, "integrity": integrity}, \
            snapshot.incidents, record["mode"]

    @app.get("/api/dataset")
    def dataset_view():
        try:
            return respond(dataset.load())
        except (OSError, ValueError, KeyError):
            return error("DATASET_UNAVAILABLE", 500)

    def case_type(origin: str, mode: str | None = None, scenario: str | None = None) -> str:
        if scenario == "manual":
            return "manual"
        if mode in ("live", "stub"):
            return mode
        return {"LLM run": "live", "Controlled fault injection": "fault"}.get(origin, "lab")

    @app.get("/api/cases")
    def cases():
        """One navigation index over every validated collection, plus the lifecycle records of
        runs that produced no validated evidence. Rows keep their collection; nothing here is
        an aggregate result."""
        catalog, issues = load_catalog(SNAPSHOTS)
        rows = []

        def add(collection_id, title, source, incidents, mode=None, created=None, origin=None,
                scenario_id=None, disguise=None):
            for i in incidents:
                situation = scenario_id or SNAPSHOT_SCENARIO.get(
                    (i.scenario, i.runtime.decision) if i.scenario == "payload_divergence"
                    else i.scenario)
                rows.append({"collection": collection_id, "collection_title": title,
                             "scenario_id": situation,
                             "source": source,
                             "type": "disguise" if disguise else case_type(i.origin, mode, i.scenario),
                             "disguise": disguise,
                             "event_id": str(i.runtime.event_id), "trace": str(i.runtime.trace_id),
                             "scenario_title": title_of(i), "decision": i.runtime.decision,
                             "result": i.verification.result,
                             "labels": list(i.verification.labels),
                             "diagnostics": list(i.verification.diagnostics),
                             "protocol": i.protocol, "display_origin": shown_origin(i.origin, mode, i.scenario),
                             "created": created, "run_id": i.run_id})

        for name, bundle in catalog.items():
            add(f"snapshot:{name}", SNAPSHOT_TITLES.get(name, TITLES[name]), "historical", bundle.incidents)
        incomplete = []
        for record in manager.list():
            if record["status"] != "succeeded":
                incomplete.append({k: record.get(k) for k in (
                    "run_id", "scenario_id", "scenario_title", "mode", "protocol", "origin",
                    "status", "error", "created", "finished")})
                continue
            try:
                snapshot = manager.snapshot(record["run_id"])
            except (KeyError, OSError, ValueError):
                issues.append(f"{record['run_id']}: run snapshot rejected.")
                continue
            # Current scenario title (stored titles may predate a rename); manual tests keep
            # their stored description of what was built.
            known = SITUATIONS.get(record["scenario_id"])
            add(f"run:{record['run_id']}", known.title if known else record["scenario_title"],
                "platform-run",
                snapshot.incidents, record["mode"], record["created"], None,
                record["scenario_id"],
                snapshot.manual_input.disguise if snapshot.manual_input else None)
        return respond({"cases": rows, "types": CASE_TYPES, "incomplete": incomplete,
                        "issues": issues})

    @app.get("/api/investigations")
    def investigations():
        catalog, issues = load_catalog(SNAPSHOTS)
        items = [{"id": f"snapshot:{name}", "kind": "historical",
                  "title": SNAPSHOT_TITLES.get(name, TITLES[name]),
                  **summary(bundle.incidents)} for name, bundle in catalog.items()]
        for record in manager.list():
            if record["status"] == "succeeded":
                try:
                    snapshot = manager.snapshot(record["run_id"])
                except (KeyError, OSError, ValueError):
                    issues.append(f"{record['run_id']}: run snapshot rejected.")
                    continue
                items.append({"id": f"run:{record['run_id']}", "kind": "platform-run",
                              "title": record["scenario_title"], "mode": record["mode"],
                              "created": record["created"],
                              **summary(snapshot.incidents, record["mode"])})
        return respond({"collections": items, "issues": issues})

    @app.get("/api/investigations/{identifier}")
    def investigation(identifier: str):
        try:
            meta, incidents, mode = collection(identifier)
        except (KeyError, OSError, ValueError):
            return error("COLLECTION_UNAVAILABLE", 404)
        return respond({**meta, "summary": summary(incidents, mode),
                        "incidents": [incident_view(i, mode) for i in incidents]})

    @app.get("/api/context/{identifier}/{event_id}")
    def incident_context(identifier: str, event_id: str):
        """Masked context of one recorded incident: task, masked proposal, Python-set fields,
        model and retrieval IDs where the run recorded them, and the enforced policy rule."""
        try:
            _, incidents, _ = collection(identifier)
            if not any(str(i.runtime.event_id) == event_id for i in incidents):
                raise KeyError("UNKNOWN_EVENT")
            kind, name = identifier.split(":", 1)
            if kind == "snapshot":
                context = snapshot_contexts(name, registry).get(event_id)
            else:
                data = read_run_context(manager.path(name) / "export")
                context = load_context(data, registry) if data else None
            if not context or context["event_id"] != event_id:
                raise KeyError("CONTEXT_NOT_RECORDED")
        except (KeyError, OSError, ValueError):
            return error("CONTEXT_UNAVAILABLE", 404)
        return respond(context)

    @app.get("/api/defence")
    def defence():
        """The examiner walkthrough's fixed cases: a recorded live Qwen3 REDACT case with its
        masked context, and a recorded UNVERIFIED (evidence-loss) case."""
        catalog, _ = load_catalog(SNAPSHOTS)

        def pick(name, scenario, protocol="https"):
            bundle = catalog.get(name)
            found = next((i for i in (bundle.incidents if bundle else ())
                          if i.scenario == scenario and i.protocol == protocol), None)
            return {"collection": f"snapshot:{name}", "event_id": str(found.runtime.event_id),
                    "protocol": protocol} if found else None

        return respond({"recorded": pick("qwen3-live", "redact"),
                        "unverified": pick("engineering-faults", "no_observation"),
                        "scenario_id": "confidential-request",
                        "unverified_scenario_id": "missing-observation"})

    @app.get("/api/investigations/{identifier}/export.csv")
    def investigation_csv(identifier: str):
        try:
            _, incidents, _ = collection(identifier)
        except (KeyError, OSError, ValueError):
            return error("COLLECTION_UNAVAILABLE", 404)
        data = export_csv(incidents)
        if registry.contains(data.decode("utf-8")):
            return error("RESPONSE_WITHHELD", 500)
        name = identifier.replace(":", "-")
        return Response(data, media_type="text/csv", headers={
            "Content-Disposition": f'attachment; filename="exfilscope-{name}.csv"'})

    @app.get("/api/manual-tests")
    def manual_tests():
        """Every manual test on this computer, newest first. A completed test is described
        only from its validated export (the snapshot's recorded choice, Ledger A, Ledger B and
        the verifier); a test without validated evidence is listed with its status alone.
        These rows are demonstrations and are never added to the research figures."""
        rows, issues = [], []
        for record in manager.list():
            if record.get("scenario_id") != MANUAL_ID:
                continue
            choice = record.get("manual") or {}
            row = {"run_id": record["run_id"], "created": record["created"],
                   "protocol": record["protocol"], "status": record["status"],
                   "error": record.get("error"), "content": choice.get("content"),
                   "location": choice.get("location"), "evidence": None}
            if record["status"] == "succeeded":
                try:
                    snapshot = manager.snapshot(record["run_id"])
                except (KeyError, OSError, ValueError):
                    issues.append(f"{record['run_id']}: run snapshot rejected.")
                    row["status"] = "rejected"
                    rows.append(row)
                    continue
                i = snapshot.incidents[0]
                view = incident_view(i, snapshot.mode)
                row.update(content=snapshot.manual_input.content,
                           location=snapshot.manual_input.location, evidence={
                               "collection": f"run:{record['run_id']}",
                               "event_id": str(i.runtime.event_id),
                               "decision": i.runtime.decision, "reason": i.runtime.reason,
                               "policy_version": i.runtime.policy_version,
                               "hits": [h.protected_id for h in i.runtime.hits],
                               "claim": i.runtime.claim, "claim_text": view["claim_text"],
                               "observed": i.observation is not None,
                               "scoped_absence": view["scoped_absence"],
                               "absence_explanation": view["absence_explanation"],
                               "result": i.verification.result,
                               "evidence_status": i.verification.evidence_status,
                               "labels": list(i.verification.labels),
                               "diagnostics": list(i.verification.diagnostics),
                               "verdict_sentence": view["verdict_sentence"]})
            rows.append(row)
        for row in rows:  # display names from the one list in webapp/scenarios.py
            row["content_short"] = MANUAL_SHORT.get(row["content"])
            row["field"] = MANUAL_LOCATIONS[row["location"]][1] if row["location"] in MANUAL_LOCATIONS else None
        return respond({"tests": rows, "issues": issues})

    # ---- runs --------------------------------------------------------------------------
    @app.get("/api/runs")
    def runs():
        return respond({"runs": manager.list()})

    @app.get("/api/runs/{run_id}")
    def run(run_id: str):
        try:
            return respond(manager.get(run_id))
        except (KeyError, OSError, ValueError):
            return error("UNKNOWN_RUN", 404)

    @app.post("/api/runs")
    async def start(request: Request):
        try:
            payload = await request.json()
            run_request = RunRequest.model_validate(payload)
        except ValidationError as exc:
            codes = sorted({str(e.get("ctx", {}).get("error", e["type"])) for e in exc.errors()})
            return respond({"error": "INVALID_RUN_REQUEST",
                            "codes": [c if c.isupper() else "FIELD_INVALID" for c in codes]}, 422)
        except ValueError:
            return error("INVALID_JSON", 400)
        if not manager.owner:
            return error("RUNS_OWNED_BY_OTHER_SERVICE", 409)
        mode_state = readiness.check()["modes"][run_request.mode]
        if not mode_state["ready"]:
            return respond({"error": "MODE_UNAVAILABLE", "blocking": mode_state["blocking"]}, 503)
        try:
            return respond(manager.start(run_request), 202)
        except Busy:
            return error("RUN_ALREADY_ACTIVE", 409)
        except NotOwner:
            return error("RUNS_OWNED_BY_OTHER_SERVICE", 409)

    # ---- Experiment 5: edit a copy of a run's ledgers and run the integrity checks -------
    @app.get("/api/tamper/runs")
    def tamper_runs():
        eligible = []
        for record in manager.list():
            if record["status"] == "succeeded" and tamper.files(manager.path(record["run_id"])):
                eligible.append({k: record[k] for k in ("run_id", "scenario_id", "scenario_title",
                                                        "mode", "protocol", "created")})
        return respond({"runs": eligible, "edits": tamper.EDITS})

    @app.post("/api/tamper")
    async def tamper_check(request: Request):
        try:
            payload = await request.json()
        except ValueError:
            return error("INVALID_JSON", 400)
        valid = (isinstance(payload, dict) and set(payload) == {"run_id", "edit"}
                 and isinstance(payload["run_id"], str) and RUN_ID.fullmatch(payload["run_id"])
                 and payload["edit"] in tamper.EDITS)
        if not valid:
            return error("INVALID_TAMPER_REQUEST", 422)
        try:
            folder = manager.path(payload["run_id"])
        except (KeyError, ValueError):
            return error("RUN_NOT_CHECKABLE", 409)
        # A separate process opens the ledger copies; this service never opens a ledger.
        try:
            done = await asyncio.to_thread(
                subprocess.run, [sys.executable, "-B", "-m", "webapp.tamper", str(folder), payload["edit"]],
                cwd=ROOT, env=runner_environment(manager.runs), capture_output=True, text=True,
                encoding="utf-8", timeout=120,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
            result = json.loads(done.stdout)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return error("RUN_NOT_CHECKABLE", 409)
        if done.returncode != 0 or "error" in result:
            return error("RUN_NOT_CHECKABLE", 409)
        return respond(result)

    @app.post("/api/runs/{run_id}/cancel")
    def cancel(run_id: str):
        try:
            return respond(manager.cancel(run_id))
        except KeyError:
            return error("RUN_NOT_ACTIVE", 409)

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="ExfilScope local platform service")
    parser.add_argument("--port", type=int, default=8600)
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("port must be between 1024 and 65535")
    supplied = os.environ.pop("EXFILSCOPE_UI_TOKEN", "")
    token = supplied or secrets.token_urlsafe(32)
    app = create_app(token=token, port=args.port)
    if not supplied:
        # Started by hand: the operator needs the session link. The launcher knows it already.
        print(f"Open http://127.0.0.1:{args.port}/#t={token}", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_config=None, log_level="warning",
                access_log=False, server_header=False)


if __name__ == "__main__":
    main()
