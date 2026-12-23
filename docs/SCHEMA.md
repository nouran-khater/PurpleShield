# Event Schema v1 (FROZEN)

Any change to this file needs agreement from all four members.
Validate a log with:  `python -m agent.schema logs\events.jsonl`

## Common fields (every event)
| field | type | notes |
|---|---|---|
| schema_version | int | always `1` |
| event_id | string | unique |
| timestamp | number | **epoch seconds** (time.time()), NOT text |
| event_type | string | `"file"` or `"process"` |
| action | string | file: created / modified / deleted / moved. process: started |

## File events (`event_type = "file"`)
| field | type | notes |
|---|---|---|
| path | string | final path (the NEW path for `moved`) |
| old_path | string or null | only for `moved` |
| filename | string | |
| extension | string | lower-case, with the dot (`.txt`) or empty |
| size | int or null | null when the file is gone (deleted) |
| entropy | number or null | optional. Shannon entropy (0..8) of the first 16 KB; only for created/modified/moved files of at least 1 KB whose extension is not in `entropy.skip_extensions` |
| process | object or null | **weak evidence, see below** |

## Process object
`pid` (int), `name`, `exe`, `cmdline` (list), `parent_pid`, `start_time`
(always keep `start_time` next to `pid`: Windows reuses PIDs).
File events add `confidence` (0 to 1) and `method`:
- `top_writer` (0.2): a guess = busiest writer that second. Often WRONG.
- `none` / process = null: unknown
(`open_handle`, 0.9, is reserved for a future reliable method. The old open-files
scan was removed: ~30 s per scan on Windows and 0 hits in the real logs.)

## Optional fields (additive, do not break v1)
- `logged_at` (number): when the agent wrote the line. `logged_at - timestamp` = lag.
- `honeypot` (object): present when the event came from the honeypot monitor:
  `decoy_id`, `decoy_event`, `placement_mode`, `observed_processes`.

## Rules
1. One stream, one format: honeypot events are converted with `agent/honeypot_adapter.py`.
2. Never claim certainty you do not have: use `confidence` and `method`.
3. Paths and thresholds live in `config.yaml`, never hard-coded.
