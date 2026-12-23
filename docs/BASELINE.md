# Baseline and before/after measurements

Measured on the Windows VM with `tools/load_test.py` (creates N files, modifies each, renames each to `.locked_test`).
"Time to log last op" = seconds after the last operation until the agent had logged all N renames.

| Metric | Before (agent v1) | After (agent v2) |
|---|---|---|
| 200 files: renames logged | 0 / 200 (waited 120 s) | 200 / 200 in 1.13 s |
| 200 files: total events logged | 4 | 1000 (created 400, modified 400, moved 200) |
| 500 files | not measured | 500 / 500 in 1.36 s |
| 1000 files | not measured | 1000 / 1000 in 1.64 s |
| Windows "buffer overflow" message | yes | not observed |
| Agent CPU during the burst (avg / max, one core) | 41.5 % / 95.2 % (200 files) | 29.4 % / 75.6 % (200), 60.0 % / 108.7 % (500), 66.1 % / 97.4 % (1000) |
| Idle CPU / RAM | about 0.2 % / 24 MB (first baseline) | about 1-2 % / 25 MB |

Notes
- The 500-file run's event counts include leftovers from an earlier run in the same log.
- 'created' events per file: 2.0 (200 files), about 1.9 (500), 1.58 (1000). Cause unverified.
- A 60704 s "time to log" once appeared because the VM clock jumped; the tool now uses a monotonic clock.
- Targets (playbook): idle CPU below 5 percent, idle RAM below 150 MB. Met.

## Phase 3 add-on: cost of measuring entropy
`python tools\load_test.py --files 1000` now writes 4 KB files, so the agent computes their entropy.

| | entropy off | entropy on (run3 / run4) |
|---|---|---|
| Renames logged (of 1000) | not measured | 1000 / 1000 (both runs) |
| Time to log last op | not measured | 14.94 s / 13.75 s |
| Agent CPU avg / max | not measured | 30.9% / 100.0% (run3), 29.7% / 101.9% (run4) |
| Idle CPU / RAM | not measured | about 1-2 % / 24-27 MB |

Notes
- `entropy off` with the updated 4 KB `load_test.py` was not re-measured on the VM (the earlier v2 baseline of 1.64 s in the table above predates Phase 3).
- `load_test_run2` (18.41 s, CPU avg/max 26.8% / 97.4%) was excluded from the table because PowerShell entered `Select` mode and paused output mid-run.
- Operations took 3.22 s (run3) and 2.73 s (run4), with `Blocked by another program (retried): 0` in all runs.
- During the burst, the agent queue peaked at `backlog=742` and drained back to `0` with `dropped=0`. Although `Time to log last op` (13.75-14.94 s) is higher than the earlier 1.64 s figure, all 1000 renames were logged cleanly and idle targets (CPU < 5%, RAM < 150 MB) remained met.
- Because `rotate_mb: 5` rotated the log mid-test, `load_test.py` (which scans only `logs/events.jsonl`) missed `created` events in run4 and partially in run3. Counting across all `logs/events*.jsonl` files showed 736 `created` events for `load_test_run4` (consistent with Known Issue #4).
- Lowering `entropy.sample_bytes` to 4096 in `config.yaml` would not reduce `load_test.py` time since its test files are already 4 KB (it would only affect larger files).