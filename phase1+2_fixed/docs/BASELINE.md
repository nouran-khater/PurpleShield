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
