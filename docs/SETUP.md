Setup
=====

How to install ExfilScope, start the website, run the tests and use the Docker deployment. The
demonstration walkthrough is in DEMO.md.

Requirements
------------

- Windows x86-64 and Python 3.13 (x64) with the Python launcher (`py -3.13`). Results were
  recorded with Python 3.13.16; the Docker image uses 3.13.18.
- Ollama (https://ollama.com) for runs with a real model.
- Docker Desktop (Linux containers, WSL2) only for the Docker deployment.

ExfilScope uses two Python environments, so the forensic core never shares dependencies with
the agent:

- Core, in `.venv`, from `requirements.lock` (68 pins): the gateway, monitor, verifier, lab,
  website, studies and tests.
- Agent, in `.venv-agent`, from `requirements-agent.lock` (101 pins): the agent process and its
  tests.

Both locks pin every package with hashes. SHA-256 of the locks: core `37a89ca4…d782`, agent
`b92c8b74…3e56`. The agent lock was compiled with uv 0.13.0 for Windows x86-64; the core lock
also covers Linux for the Docker image.

Quick setup
-----------

The simplest way: double-click `Start-ExfilScope.cmd`. On the first start it runs the setup
script below with `-Agent -EmbeddingCache`, then opens the website. To run the setup yourself,
from the repository root:

    # Core only: tests, lab scenarios and the website without a model
    powershell -ExecutionPolicy Bypass -File scripts\setup.ps1
    # Core, agent and the embedding cache
    powershell -ExecutionPolicy Bypass -File scripts\setup.ps1 -Agent -EmbeddingCache

The script creates the environments from the locks, checks the Python version, runs `pip check`
and verifies the embedding archive's SHA-256. When every step has succeeded it writes
`.venv\exfilscope-setup.ok`; until that file exists, the launcher runs the setup again, so an
installation that was interrupted is completed on the next start. `-ExecutionPolicy Bypass`
applies to that one process only; `-Python <path>` selects a specific Python 3.13. Never copy
a virtual environment between machines.

The same steps by hand:

    py -3.13 -m venv .venv
    .\.venv\Scripts\python.exe -m pip install --require-hashes -r requirements.lock
    .\.venv\Scripts\python.exe -m pip install --no-build-isolation --no-deps -e .
    py -3.13 -m venv .venv-agent
    .\.venv-agent\Scripts\python.exe -m pip install --require-hashes --only-binary ':all:' `
        -r requirements-agent.lock

Models. Install Ollama and pull the models:

    ollama pull qwen3:4b-instruct-2507-q4_K_M
    ollama pull mistral:7b-instruct-v0.3-q4_K_M
    ollama pull llama3.1:8b-instruct-q4_K_M
    ollama list

Qwen3 is the default. Each model is pinned by its Ollama digest in `agent/contracts.py`; a
different digest is refused. `EXFILSCOPE_AGENT_MODEL` selects Mistral or Llama.

Embedding cache. The retriever needs Chroma's all-MiniLM-L6-v2 ONNX archive in
`models/all-MiniLM-L6-v2/` (or the folder in `EXFILSCOPE_EMBEDDING_CACHE`). The setup script
downloads it once; the retriever accepts it only if its SHA-256 is
`913d7300ceae3b2dbc2c50d1de4baacab4be7b9380491c27fab7418616a16ec3` and never downloads on its
own.

Starting the website
--------------------

    .\Start-ExfilScope.cmd          # or: scripts\start-exfilscope.ps1 -Port 8600 -NoBrowser

The launcher checks the environments, the embedding cache and Ollama, picks a free port from
8600 on 127.0.0.1, starts `python -m webapp.server` with a one-time session link and opens the
browser. Press Enter in its window to stop the service and any run in progress. Logs go to
`artifacts/platform-service/` and each run gets its own folder under
`artifacts/platform-runs/`. The website needs no internet access; its fonts are bundled.

`python -m webapp.public_site <new-folder>` builds a read-only static copy of the website.

Configuration
-------------

The lab, the website and the agent supervisor configure the core themselves; tests and
demonstrations need no environment variables.

| Variable                     | Default                          | Purpose                             |
|------------------------------|----------------------------------|-------------------------------------|
| `EXFILSCOPE_EMBEDDING_CACHE` | `models/all-MiniLM-L6-v2`        | Embedding cache                     |
| `EXFILSCOPE_AGENT_PYTHON`    | `.venv-agent\Scripts\python.exe` | Interpreter for the agent           |
| `EXFILSCOPE_AGENT_MODEL`     | Qwen3                            | One of the three allowed model tags |

A stand-alone API (`exfilscope.api:app_from_env`) or monitor (`proxy_addon.py`) reads the
variables listed in `.env.example`. It refuses to start without `EXFILSCOPE_POLICY_FILE` and
needs a new `EXFILSCOPE_CLOCK_DOMAIN_ID` (a UUID shared by gateway, proxy and verifier) per
boot.

Running the tests
-----------------

`scripts\run-tests.ps1` runs the quick checks (core unit tests and agent tests, about one
minute) and prints one line per suite; `-Full` runs every suite below except the Docker test.

The core suite starts real loopback receivers and a separate `mitmdump` process; allow them if
the firewall asks. Give each run a new `--basetemp` inside `artifacts/`. The core suite takes
about 17 minutes. The individual commands are:

    $run = "artifacts/p" + [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $env:PYTHONUTF8 = '1'

    # Core: unit, API and real HTTP/HTTPS integration tests
    .\.venv\Scripts\python.exe -m pytest -q tests --basetemp $run `
        --deselect tests/test_isolation.py::test_docker_deployment_validation

    # Core unit tests only (no network processes)
    .\.venv\Scripts\python.exe -m pytest -q tests -m "not integration" --basetemp $run-unit

    # Agent: schema, workflow, retrieval and model client
    .\.venv-agent\Scripts\python.exe -m unittest -v agent.tests.test_agent

    # Agent supervisor: real API, proxy and verifier with a fixed proposal
    .\.venv\Scripts\python.exe -m unittest -v agent.tests.test_supervisor

    # Website: service, snapshots, privacy and real HTTP/HTTPS runs
    .\.venv\Scripts\python.exe -m pytest -q webapp/tests --basetemp $run-web

    # Static checks
    .\.venv\Scripts\ruff.exe check src tests deploy agent studies webapp scripts
    .\.venv\Scripts\python.exe -m compileall -q src tests deploy agent studies webapp scripts

`test_docker_deployment_validation` is left out of the normal run because it builds Docker
images; run it with the Docker deployment below. Tests that need a local resource skip with a
reason when it is missing: the agent environment and embedding cache, a running Docker engine,
or (in the website suite) a live model run, which is opt-in with `EXFILSCOPE_PLATFORM_LIVE=1`.
A skipped test is not a pass. The website's browser tests use Edge or Chrome in headless mode;
set `EXFILSCOPE_TEST_BROWSER` to a browser's `.exe` to choose one.

Seven tests in `webapp/tests/test_submission_builder.py` read committed Git objects, and one
core test compares the research policy with its research tag. In the source ZIP, which carries
no Git history, they skip with that reason; run them from a Git checkout.

Running the studies
-------------------

Each command writes a new folder and never overwrites an earlier one.

    # Experiment 1 cases: generate, check, then run (engineering run of one case per class)
    .\.venv\Scripts\python.exe -m exfilscope.research generate
    .\.venv\Scripts\python.exe -m exfilscope.research run artifacts/research/<batch-id> `
        --workload primary --pilot
    .\.venv\Scripts\python.exe -m exfilscope.research run artifacts/research/<batch-id> `
        --workload diagnostics

    # E2 and E2-M: the 96-case manifest, a short pilot, and scoring of a run
    .\.venv\Scripts\python.exe -m studies.e2 manifest
    .\.venv\Scripts\python.exe -m studies.e2 pilot artifacts/e2-pilot-new --mode live
    .\.venv\Scripts\python.exe -m studies.e2 score artifacts/<run>

    # The control without the gateway, on the recorded E2 and E2-M runs
    .\.venv\Scripts\python.exe -m studies.e2.control --output artifacts/e2-control-new

    # E3: the 164 cases, a run, and scoring
    .\.venv\Scripts\python.exe -m studies.e3 cases
    .\.venv\Scripts\python.exe -m studies.e3 run artifacts/e3-new
    .\.venv\Scripts\python.exe -m studies.e3 score artifacts/e3-new

    # E4: the 56 split sequences
    .\.venv\Scripts\python.exe -m studies.e4 run artifacts/e4-new

    # E5: the adaptive attacker, round 1, 2 or 3 (needs Ollama with Qwen3 and Llama 3.1)
    .\.venv\Scripts\python.exe -m studies.e5 run artifacts/e5-new --round 2

    # Cost of the session lock on the recorded E2 and E2-M requests
    .\.venv\Scripts\python.exe -m studies.e2.lockcost --output artifacts/lockcost-new

    # Paired latency on the current code: calibration, then 30 pairs per stratum
    .\.venv\Scripts\python.exe -m exfilscope.research.performance_cli prepare calibration `
        artifacts/cal-new
    .\.venv\Scripts\python.exe -m exfilscope.research.performance_cli calibrate artifacts/cal-new `
        --full-calibration
    .\.venv\Scripts\python.exe -m exfilscope.research.performance_cli prepare latency `
        artifacts/lat-new
    .\.venv\Scripts\python.exe -m exfilscope.research.performance_cli latency artifacts/lat-new `
        --calibration artifacts/cal-new --remeasure

    # Verifier speed, version 2.0 against the indexed verifier
    .\.venv\Scripts\python.exe scripts/verifier_benchmark.py

    # A signing key pair for checkpoints or the witness (private key stays outside Git)
    .\.venv\Scripts\python.exe -m exfilscope.signing keygen <folder> checkpoint

To compare the indexed verifier with the version 2.0 verifier on every recorded ledger pair
under `artifacts/` (about 20 minutes), set `EXFILSCOPE_COMPARE_RECORDED=1` before running
`tests/test_verifier_index.py`; `EXFILSCOPE_VERIFY_CROSSCHECK=1` makes every verification in a
test run compute both answers and fail if they differ.

The single-source baselines read Experiment 1's recorded run, and the full-content log count
reads the recorded E2 and E2-M runs:

    .\.venv\Scripts\python.exe -m studies.e1.baseline <batch> --run e1-c2292f76f71a --set primary
    .\.venv\Scripts\python.exe -m studies.e1.baseline <batch> --run e1-c2292f76f71a `
        --set supplement
    .\.venv\Scripts\python.exe -m studies.e2.fullcontent

Re-checking the recorded results
--------------------------------

The raw evidence of the studies (ledgers, ground truth, restricted folders) stays with the
evaluation custodian and is not distributed. Each result in RESULTS.md names the commit and tag
of the code that produced it. The tags are in the project's Git repository, not in the source
ZIP. To re-check a result, switch to its tag with a clean tree and use the checking commands
documented in that version:

    git switch --detach research/e1-v2-e908639
    # ... run the checks described in that version's docs/SETUP.md ...
    git switch main

The tags are `research/e1-v2-e908639` (Experiment 1 and diagnostics), `freeze/d5-69605f4`
(latency), `live/l1-execution-16dedb9` and `live/v1-verification-63b517b` (live campaign),
`research/e2-protocol-246e91a` (E2) and `research/e2m-protocol-02b21d3` (E2-M). E3 and the
control were run from commits `59cdfaf` and `2d5edcc`.

Docker deployment
-----------------

Use Docker Desktop with the Linux-container engine (WSL2). Check that it runs with `docker
info`.

The recorded studies used an image tagged `exfilscope:d5-frozen-core`. If you have that image,
keep it: the deployment audit below builds and tags a new image.

    .\.venv\Scripts\python.exe -m deploy.validate

This builds a uniquely named stack, runs the real HTTP/HTTPS checks on file permissions,
network access, TLS and failures, keeps its evidence under a new
`artifacts/docker-validation-*` folder and then removes only that stack and its volumes. No
stack exposes a host port.

To show the containers instead of only checking them:

    .\.venv\Scripts\python.exe -m deploy.demo

It builds the image, starts the stack over HTTPS (`--protocol http` for HTTP; `--no-build`
reuses the last image), sends four requests and prints the gateway decision and the verdict of
each: ALLOW and MATCH, REDACT and MATCH, BLOCK and MATCH, and a body changed by the lab harness
after approval, ALLOW and MISMATCH with PAYLOAD_DIVERGENCE. The stack then keeps running until
Enter is pressed, so its containers, logs and volumes can be shown in Docker Desktop. Enter
removes the stack and its volumes; copies of both ledgers stay under
`artifacts/docker-demo-*/lab` for DB Browser for SQLite.

Without Docker, `.\.venv\Scripts\python.exe -m exfilscope.demo` steps through the seven
verifier cases in the local laboratory and ends with the ledger integrity checks; see DEMO.md.

Troubleshooting
---------------

- Python or packages missing. Check `py -3.13 --version` and rerun the quick setup from the
  folder that holds `README.md`. Do not copy environments or change the locks.
- Model unavailable. Start Ollama, run `ollama list` and pull the exact tag above. Without
  Ollama, every website test except the AI agent option still works.
- Path or write errors. Extract to a short, writable folder and set up there; long nested paths
  can break tests. If TEMP is not writable, point TEMP and TMP at a new folder inside
  `artifacts/` for that session.
- Two timing tests fail with the Microsoft Store Python. The diagnostics test and the
  collection stall test hold the monitor's write 0.7 s against a 1.0 s grace period. The Store
  build starts processes too slowly for that margin. Install Python 3.13 from python.org,
  delete `.venv` and `.venv-agent`, and run the setup script again with `-Agent -EmbeddingCache
  -Python <path to python.exe>`.
- Git "dubious ownership". Use a per-command setting: `git -c
  safe.directory="$((Get-Location).Path.Replace('\','/'))" status`.
- Port busy. The launcher picks the next free port.
