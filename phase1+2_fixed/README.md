# PurpleShield: Phases 1 and 2 (clean, fixed version)

What exists so far:
- **Phase 1, `agent/`**: watches a folder and the running processes and writes every event to `logs/events.jsonl` (Event Schema v1).
- **Phase 2, `honeypot/`**: decoy files, a placement scorer, a rotator, a live monitor and attack simulators.

This folder is the **fixed** version: the agent no longer loses events under fast bursts, and all paths are relative so it runs on any machine.
**Everything here runs ONLY inside the isolated Windows VM, after taking a Snapshot. No real malware.**

## Quick start (Windows PowerShell, from this folder)

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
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

Load test for the agent (agent must be running): `python tools\load_test.py --files 200`.
Real .docx/.xlsx/.pdf decoys (optional): `pip install -r requirements-decoys.txt`.

## Layout

| Path | What |
|---|---|
| `agent/` | file monitor, process monitor, JSONL event store, schema validator, honeypot adapter |
| `honeypot/` | Pair B's Phase 2 code (only the file paths were changed, logic untouched) |
| `unit_tests/` | automated tests |
| `tools/` | environment check, load test |
| `docs/` | `SCHEMA.md`, `ARCHITECTURE.md`, `KNOWN_ISSUES.md`, `BASELINE.md` |
| `config.yaml` | every path and threshold (paths are relative to this folder) |

## Rules
1. The Event Schema v1 (`docs/SCHEMA.md`) and the EventStore interface are frozen; tell the other pair before changing them.
2. Paths and thresholds live in `config.yaml`, never in the code.
3. Never claim certainty you do not have: process attribution is a weak guess (confidence 0.2).
4. Read `docs/KNOWN_ISSUES.md` before building on top of this.
