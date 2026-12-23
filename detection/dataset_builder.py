"""Turns simulator runs into a labelled table (CSV):  one row per window.

Inputs : logs/events*.jsonl (all rotated files) and datasets/runs/*.json (written by simulator/run_scenario.py)
Output : datasets/dataset.csv  with columns
         run_id, scenario_id, kind, holdout, window_start, window_end, label, affected_so_far, <FEATURE_NAMES>
Labels : attack run -> 1 if the window overlaps the attack interval, else 0 (setup windows are normal activity);
         benign run -> 0;  suspicious run (possible data theft) -> -1 (kept for the rules, not used to train ML).
Each run is cut out of the log by time and its windows are built from ITS events only (a controlled experiment:
the previous run cannot leak into the 60 s history). The cleanup at the end of a run is never part of the data.

Protect the results: keep run_id/scenario_id on every row and split by scenario or run, NEVER by row; keep the
holdout scenarios out of training. The data is simulated, say so in the report.
"""
import csv
import glob
import json
import os
import sys

from agent.config import load_config
from detection.features import FEATURE_NAMES, annotate, extract_features
from detection.windows import build_windows

META_COLUMNS = ["run_id", "scenario_id", "kind", "holdout", "window_start", "window_end", "label", "affected_so_far"]


def load_events(log_path):
    """All events from logs/events.jsonl and its rotated files (events.<time>.jsonl), skipping corrupt lines."""
    base, ext = os.path.splitext(log_path)
    files = sorted(glob.glob(f"{glob.escape(base)}.*{glob.escape(ext)}")) + [log_path]
    events = []
    for path in files:
        if not os.path.exists(path):
            continue
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    events.sort(key=lambda e: e["timestamp"])
    return events


def label_window(meta, w):
    if meta["kind"] == "attack":
        return 1 if (w.start < meta["activity_end"] and w.end > meta["activity_start"]) else 0
    return 0 if meta["kind"] == "benign" else -1


def rows_for_run(meta, events, cfg):
    det = cfg["detection"]
    evs = [e for e in events if meta["start"] <= e["timestamp"] < meta["cleanup_start"]]
    windows = build_windows(evs, det["window_seconds"], det["step_seconds"], det["long_window_seconds"])
    ann_all = annotate(evs, meta.get("decoy_paths"), cfg)
    rows = []
    for w in windows:
        feats = extract_features(w, meta.get("decoy_paths"), cfg)
        affected = len({a["path"] for a in ann_all if a["ts"] < w.end and a["affects_existing"]})
        row = {"run_id": meta["run_id"], "scenario_id": meta["scenario_id"], "kind": meta["kind"],
               "holdout": int(bool(meta["holdout"])), "window_start": round(w.start, 3), "window_end": round(w.end, 3),
               "label": label_window(meta, w), "affected_so_far": affected}
        row.update(feats)
        rows.append(row)
    return rows


def build_dataset(cfg=None, out_csv=None, log=print):
    cfg = cfg or load_config()
    det = cfg["detection"]
    runs_dir = os.path.join(det["dataset_dir"], "runs")
    out_csv = out_csv or os.path.join(det["dataset_dir"], "dataset.csv")
    events = load_events(cfg["log_path"])
    metas = []
    for path in sorted(glob.glob(os.path.join(runs_dir, "*.json"))):
        with open(path, encoding="utf-8") as f:
            metas.append(json.load(f))
    if not metas:
        raise SystemExit(f"no run metadata in {runs_dir}. Generate data first: python -m simulator.run_all")
    rows = []
    for meta in sorted(metas, key=lambda m: m["start"]):
        r = rows_for_run(meta, events, cfg)
        log(f"  {meta['run_id']:<40} {len(r):>3} windows  ({meta['kind']})")
        rows.extend(r)
    os.makedirs(os.path.dirname(out_csv), exist_ok=True)
    with open(out_csv, "w", newline="", encoding="utf-8") as f:
        wr = csv.DictWriter(f, fieldnames=META_COLUMNS + FEATURE_NAMES)
        wr.writeheader()
        wr.writerows(rows)
    pos = sum(1 for r in rows if r["label"] == 1)
    log(f"Wrote {out_csv}: {len(rows)} windows from {len(metas)} runs ({pos} attack windows)")
    return out_csv


if __name__ == "__main__":
    build_dataset()
