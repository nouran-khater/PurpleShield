# Known issues and limitations (honest list)

Status: FIXED, OPEN (to do), LIMIT (inherent to the approach, goes into the report's Limitations section).

| # | Issue | Evidence | Status |
|---|---|---|---|
| 1 | Agent lost events in a burst | 200-file test: 4 events logged of about 600, plus a Windows "buffer overflow" message | FIXED (queue + worker, open-files scan removed, 1 MB watch buffer). Now 1000/1000 renames at 1000 files |
| 2 | Process attribution is unreliable | guesses pointed at background services (Copilot, Windows Update, Defender...), none was the real actor; the "who has the file open" scan took ~30 s and never hit | LIMIT. Kept only as a weak guess (confidence 0.2) |
| 3 | 1 s process polling misses short-lived processes (e.g. vssadmin, children in a process tree) | by design | LIMIT. Try `process_poll_seconds: 0.5` and measure; real fix needs WMI/ETW/Sysmon |
| 4 | 'created' events per file drop under very fast bursts (2.0 at 200 files, 1.58 at 1000) | BASELINE.md | OPEN, unverified whether events are lost. Anything built on top should count unique files and not rely on 'created' counts |
| 5 | Log rotation could collide within the same second (data loss / crash) | unit test | FIXED |
| 6 | `query()` crashed on a truncated last line | unit test | FIXED |
| 7 | Self-filter matched look-alike folders (`agent2`) | unit test | FIXED |
| 8 | Unbounded memory growth in the process/debounce tables | code review | FIXED |
| 9 | Honeypot events were not Schema v1 (text timestamp, no `schema_version`) | `python -m agent.schema` | MITIGATED by `agent/honeypot_adapter.py`; Pair B should emit v1 directly |
| 10 | Hard-coded `C:\PurpleShield\...` paths in Pair B's scripts | code review | FIXED in this folder (only the paths were changed, logic untouched); originals unchanged in the old folder |
| 11 | `observed_processes` is cut at 25 names after alphabetical sorting and excludes `powershell.exe`/`cmd.exe` | code review | OPEN (Pair B) |
| 12 | Honeypot relocation search hashes every file each loop while a decoy is missing | code review | OPEN (Pair B) |
| 13 | monitor and rotator write `honeypots.json` without a lock | code review | OPEN (Pair B) |
| 14 | `simulator_v2` touches decoys only and "encrypts" by appending 128 bytes (no rewrite, no extension change) | code review | OPEN. A better simulator (varied speed, order, extensions, sizes, regular files) is needed before any detection work |
| 15 | Two decoy sets (our `!000_*` files and the registry decoys) | folder listing | OPEN (decide one) |
| 16 | "Ransomware encrypts alphabetically" is an assumption, not a rule | literature | LIMIT. Do not rely on decoy ordering alone |
| 18 | Agent CPU reaches about one full core during a 1000-file burst (idle is 1-2 percent) | BASELINE.md | OPEN, cause not measured |
| 19 | The agent runs in user mode: ransomware with admin rights could stop it or delete the log | n/a | LIMIT |
| 20 | All data is simulated; no real ransomware is used (on purpose) | n/a | LIMIT. Report accuracy as "on the simulator" |
| 21 | File reads are invisible to the agent, so data theft by reading cannot be seen (only a big archive appearing) | OS behaviour | LIMIT. Alerts say "possible" |
| 22 | Entropy cannot be used for already-compressed formats (.docx, .xlsx, .jpg ...) and there is no baseline for old files | design | LIMIT. See docs/PHASE3.md |
| 23 | A legitimate updater that rewrites many files looks like mass modification | benign_updater_like scenario | OPEN: needs the Phase 4 allow-list; the process identity is not trusted |
| 24 | Detection thresholds and weights are initial guesses tuned on simulated data | n/a | LIMIT. Report as "on the simulator" |
| 25 | Measuring entropy costs CPU during bursts (on the Linux test box: about 39 percent vs 13 percent average for 1000 files, with no lag) | load test | CHECK on the VM; if the agent starts lagging lower `entropy.sample_bytes` or set `entropy.enabled: false` |
| 26 | The data-staging indicator depends on the file size seen in events; a very fast archive write may be seen only partly | simulator | LIMIT |
| 27 | Window-level detection says "this window is an attack", but a fast attack (150 files in 1-2 s) is already over when a 10 s window closes; stopping it in time is a Phase 5 problem (shorter windows, decoy-first alerts) | evaluation | OPEN (Phase 5) |
| 28 | Reading a file for entropy made Windows refuse other programs' rename/delete of that file (WinError 32) | load test on the VM | FIXED: files are opened with FILE_SHARE_DELETE. Untested by unit tests (Windows only): check `Blocked by another program` stays 0 in the load test |
| 29 | Pair B's monitor hashes decoy files with a normal open(), which can briefly block a rename/delete of a decoy | code review | OPEN (Pair B): same fix as #28 |

