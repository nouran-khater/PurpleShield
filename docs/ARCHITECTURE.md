# Architecture (Phases 1 to 3)

```
 test_area/  (watched folder)
   | file changes                                  running processes
   v                                                    v
 watchdog -> Self-Filter -> Debounce -> queue -> worker      process loop (polls every 1 s)
                                                   |                |
                                                   +------> logs/events.jsonl   (Event Schema v1)

 honeypot_monitor.py (polls every 1.5 s) -> logs/honeypot_events.jsonl
                                              |  agent/honeypot_adapter.py (converts to Schema v1)
                                              v
                                   logs/honeypot_events_v1.jsonl
```

## Phase 3 on top

```
 logs/events*.jsonl -> detection/windows -> detection/features -> rules + Random Forest (+ Isolation Forest note)
                                                                   -> pipeline.score(window) -> logs/decisions.jsonl
 simulator/ (scenarios) -> datasets/runs/*.json (labels) -> detection/dataset_builder -> datasets/dataset.csv -> detection/ml
```

## Contracts
- **Event Schema v1**: `docs/SCHEMA.md`. Validate with `python -m agent.schema <file.jsonl>`.
- **score(window)** (`detection/pipeline.py`) returns exactly: `risk` (0..1), `level` (unknown/low/medium/high/critical), `reasons` (list of text), `features` (dict), `window` ({start, end, n_events}), `detector` (rules/ensemble), `model_version`.
- **Window** (`detection/windows.py`): `Window(start, end, events, history)`; `history` is the last 60 s and contains `events`.
- **Run metadata** (`datasets/runs/<run_id>.json`): `run_id`, `scenario_id`, `kind`, `holdout`, `start`, `activity_start`, `activity_end`, `cleanup_start`, `decoy_paths`, `files_touched`, `seed`, `params`.
- **EventStore** (`agent/event_store.py`): `append(event)` and `query(event_type=None, since=None, limit=None)`.
  `query` skips corrupt lines and counts them in `skipped_lines`.

## Design decisions backed by measurements (see BASELINE.md)
- The first agent lost most events in a 200-file burst. Causes: slow work on the thread that receives Windows events, and
  `psutil.open_files()` over all processes (about 30 s per scan on the VM, it froze the agent).
  Fix: queue + worker thread, the open-files scan removed, a bigger Windows watch buffer.
- Attribution is weak, so nothing should depend on which process did it.
- One new file produces several events, so anything built on the log should count unique files, not raw events.
