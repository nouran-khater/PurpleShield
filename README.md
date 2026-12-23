# PurpleShield: Phases 1 to 3 (clean, fixed version)

What exists so far:
- **Phase 1, `agent/`**: watches a folder and the running processes and writes every event to `logs/events.jsonl` (Event Schema v1), including the entropy of changed files.
- **Phase 2, `honeypot/`**: decoy files, a placement scorer, a rotator, a live monitor and attack simulators.
- **Phase 3, `detection/` and `simulator/`**: windows, features, rules, Random Forest and Isolation Forest, `score(window)`, a live detector, a scenario simulator and the evaluation. See `docs/PHASE3.md`.

This folder is the **fixed** version: the agent no longer loses events under fast bursts, and all paths are relative so it runs on any machine.
**Everything here runs ONLY inside the isolated Windows VM, after taking a Snapshot. No real malware.**

## Quick start (Windows PowerShell, from this folder)

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt -r requirements-ml.txt
python tools\check_env.py
python -m pytest unit_tests -q --basetemp=.pytest_tmp
```

Run the agent (PowerShell as Administrator shows more process details). Always run it from THIS folder:

```powershell
python -m agent.main          # Ctrl+C to stop; do not click inside the window (it pauses the output)
```

Try it: in another window create, edit, rename and delete a file inside `test_area\`, then look at `logs\events.jsonl`.
Check any log against the schema: `python -m agent.schema logs\events.jsonl`.

Honeypots (each in its own window):

```powershell
python honeypot\honeypot_generator.py          # creates decoys in test_area\decoys_demo + logs\honeypots.json
python honeypot\placement_scorer.py            # demo: scores folders, writes logs\placement_plan.json
python honeypot\honeypot_monitor.py --interval 1.5
python honeypot\simulator_v2.py --scenario modify --count 3 --rollback
python honeypot\normal_activity.py             # harmless normal activity (for comparison)
```

Convert honeypot events to the agent's format:
`python -m agent.honeypot_adapter logs\honeypot_events.jsonl logs\honeypot_events_v1.jsonl`

Phase 3 (needs the agent running in another window, see `docs/PHASE3.md`):

```powershell
python -m simulator.run_all --reps 3                 # generates the data (about 40 min). Quick smoke test: --reps 1 --time-scale 0.3
python -m detection.dataset_builder                  # runs + logs -> datasets\dataset.csv
python tools\ml_day.py                               # the same baseline for everyone
python -m detection.ml.train                         # trains and saves versioned models in models\
python -m detection.ml.evaluate                      # Rules vs Isolation Forest vs Random Forest -> docs\EVALUATION_RESULTS.md
python -m detection.live                             # scores the live log every 5 s, writes logs\decisions.jsonl
```

Load test for the agent (agent must be running): `python tools\load_test.py --files 200`.
Real .docx/.xlsx/.pdf decoys (optional): `pip install -r requirements-decoys.txt`.

## Layout

| Path | What |
|---|---|
| `agent/` | file monitor, process monitor, JSONL event store, schema validator, honeypot adapter |
| `honeypot/` | Pair B's Phase 2 code (only the file paths were changed, logic untouched) |
| `detection/` | Phase 3: windows, features, rules, ML, `score(window)`, live detector |
| `simulator/` | Phase 3: scenario catalog, attack simulator, benign workloads |
| `datasets/` | `dataset.csv` (committed, so everyone trains on the same data) and local run metadata |
| `unit_tests/` | automated tests |
| `tools/` | environment check, load test |
| `docs/` | `SCHEMA.md`, `ARCHITECTURE.md`, `PHASE3.md`, `KNOWN_ISSUES.md`, `BASELINE.md`, `EVALUATION_RESULTS.md` |
| `config.yaml` | every path and threshold (paths are relative to this folder) |

## Rules
1. The Event Schema v1 (`docs/SCHEMA.md`) and the EventStore interface are frozen; tell the other pair before changing them.
2. Paths and thresholds live in `config.yaml`, never in the code.
3. Never claim certainty you do not have: process attribution is a weak guess (confidence 0.2).
4. Read `docs/KNOWN_ISSUES.md` before building on top of this.
5. `score(window)` (`detection/pipeline.py`) is frozen: it always returns risk, level, reasons, features, window, detector, model_version.
6. Evaluate by scenario, never by row; never tune on the holdout scenarios.
