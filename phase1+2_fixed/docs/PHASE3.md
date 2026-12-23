# Phase 3: behavioural detection + ML (Pair A)

Goal: notice an attack from how files change, before it spreads, first with rules and then with ML, and always say why.

## Pipeline

```
logs/events*.jsonl --> windows (10 s, step 5 s, plus a 60 s view)
                   --> features (unique files, entropy, decoy hits, shadow-copy text ...)
                   --> rules (weights in config.yaml)  +  Random Forest  (+ Isolation Forest as a "looks unusual" note)
                   --> score(window) = {risk, level, reasons, features, ...} --> logs/decisions.jsonl
```

| File | What it does |
|---|---|
| `agent/entropy.py` + agent change | the agent measures the entropy of the first 16 KB of created/modified/renamed files (event field `entropy`) |
| `detection/windows.py` | `build_windows` (deterministic sliding windows) and `window_ending_at` (live) |
| `detection/features.py` | `extract_features(window)`: 20 numbers, always all present |
| `detection/indicators.py` | shadow-copy command text; POSSIBLE data staging (big archives) |
| `detection/rules.py` | rule-based risk score with a reason for every contribution |
| `detection/pipeline.py` | `score(window)`: the frozen interface other phases call |
| `detection/decision_log.py` | one JSON line per decision |
| `detection/dataset_builder.py` | simulator runs to a labelled CSV |
| `detection/ml/` | `train_random_forest.py`, `train_isolation_forest.py`, `train.py`, `evaluate.py`, `registry.py` |
| `detection/live.py` | follows the live log and scores every 5 s |
| `simulator/` | scenario catalog (18 scenarios), attack simulator, benign workloads, `run_all.py` |
| `tools/ml_day.py` | the same baseline for all four members |

## How the data is made (and labelled)

`python -m simulator.run_all` runs every scenario several times with different random parameters (speed, order,
extensions, sizes, folders). Each run: create files and decoys, wait 10 s, do the activity, wait 3 s, delete everything.
`datasets/runs/<run_id>.json` records when the activity started and ended; that is what labels the windows.
Setup windows are label 0 (normal activity), the cleanup is never part of the data, and each run is cut out of the log
on its own so one run cannot leak into another run's 60 s history.

## Evaluation rules (so the numbers can be trusted)

* **Split by scenario, never by row.** Cross-validation is leave-one-scenario-out.
* **Holdout scenarios** (`holdout_unusual_variant`, `holdout_benign_build_output`) are never used for training or for
  choosing a threshold. Look at them once, at the end.
* **No single feature may decide everything.** `evaluate` prints the feature importances and an ablation without
  `honeypot_hits` and `shadow_copy_indicator`.
* Results are written to `docs/EVALUATION_RESULTS.md`. Quote them as "on the simulator".

## What the detector cannot do (write these in the report)

* **Reads are invisible.** The OS does not report file reads, so data theft by reading cannot be seen; only a big archive
  appearing can, and it is always reported as POSSIBLE data staging.
* **Entropy is blind for already-compressed formats** (.docx, .xlsx, .jpg, .zip ...). The agent skips them on purpose.
  Encrypting such files in place and keeping their extension is only visible through mass modification.
* **No baseline entropy:** the agent has no record of what an old file looked like, so it uses absolute entropy,
  not "entropy jumped". Tiny files (under 1 KB) show no entropy evidence.
* **Process identity is not used** (attribution is a weak guess), so a trusted updater that rewrites many files looks
  like mass modification. Phase 4's allow-list has to handle that.
* The shadow-copy indicator needs the process monitor to catch the command line (it polls every second).
* All data is simulated, from a Python simulator with a known key; real ransomware varies more.

## Troubleshooting
* **"The agent is not running"**: start `python -m agent.main` in another PowerShell window first (run every command from the project folder).
* **Windows Security complains about the simulator** (it renames many files to `.locked` and writes random-looking bytes): it only ever touches
  `test_area\sim_runs\`, inside the VM. If it blocks the runs, add `test_area` as an exclusion in the VM's Windows Security, never on a real machine.
* **`pip install -r requirements-ml.txt` fails**: Python 3.14 may lack wheels for a library; install Python 3.12 next to it and create a new venv.
* **Few windows / few runs**: raise `--reps` (4 is a good start). The dataset is small by nature: report the numbers with that caveat.
* **A run looks wrong**: delete `datasets\runs\<run_id>.json` and rebuild the dataset; its events are then simply ignored.

