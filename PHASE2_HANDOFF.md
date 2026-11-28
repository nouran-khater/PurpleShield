# PurpleShield — Phase 2 Handoff

## Overview
Phase 2 focused on running the behavioral monitoring agent alongside simulation scripts (`normal_activity.py` and `simulator_v1.py`) and verifying captured telemetry in `logs/events.jsonl`.

## What Was Done
- Installed required runtime dependencies for the agent (`psutil`, `pyyaml`, `watchdog`).
- Ran the monitoring agent (`python -u -m agent.main`) and confirmed real-time event logging to `logs/events.jsonl` along with baseline CPU/RAM metrics.
- Tested benign file behavior (`normal_activity.py`) and simulated ransomware lock/rename behavior (`simulator_v1.py`), plus recovery with `python simulator_v1.py --restore`.
- Inspected `events.jsonl` to verify file and process telemetry fields (`schema_version`, `event_id`, `timestamp`, file metadata, and `process` details).

## Key Findings & Observations
- **Benign vs. Simulation:** `normal_activity.py` performs gradual, expected file operations, while `simulator_v1.py` batch-modifies and renames files in `test_area` to `.locked_sim` (running it repeatedly without `--restore` produced `.locked_sim.locked_sim`).
- **Process Attribution:** Fast/short-lived events can show `process: null`, and background processes (such as `OneDrive.exe`, `copilotapp.exe`, or `svchost.exe`) may appear alongside file events due to heuristic attribution or concurrent OS/cloud activity.

## Clean State & Next Steps for the Team
- Ensure `test_area` is restored to clean test files before starting a new test run.
- Stop the running agent cleanly with `Ctrl + C` when done testing.
- Ready for Phase 3 (detection/scoring logic, alerting/response rules, and further evaluation).