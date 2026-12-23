"""Trains the FINAL models on every non-holdout window and saves them (versioned) in models/.

    python -m detection.ml.train                 (uses datasets/dataset.csv)
"""
import os
import sys

from agent.config import load_config
from detection.features import FEATURE_NAMES
from detection.ml import data, registry, train_isolation_forest as tif, train_random_forest as trf


def train_and_save(csv_path=None, cfg=None, log=print):
    cfg = cfg or load_config()
    det = cfg["detection"]
    csv_path = csv_path or os.path.join(det["dataset_dir"], "dataset.csv")
    df = data.load_dataset(csv_path)
    tr = data.train_rows(df)
    if tr["label"].nunique() < 2:
        raise SystemExit("the dataset needs both benign (0) and attack (1) windows")
    meta_common = {"feature_names": FEATURE_NAMES, "dataset": os.path.basename(csv_path),
                   "windows": int(len(tr)), "attack_windows": int((tr["label"] == 1).sum()),
                   "scenarios": sorted(tr["scenario_id"].unique().tolist()), "holdout_excluded": True}
    rf = trf.fit(tr, det["ml"])
    v_rf = registry.save_model(rf, "rf", {**meta_common, "importances": rf["importances"]}, det["model_dir"])
    iso = tif.fit(tr[tr["label"] == 0], det["ml"])
    v_if = registry.save_model(iso, "iforest", {**meta_common, "threshold": iso["threshold"]}, det["model_dir"])
    log(f"Saved rf {v_rf} and iforest {v_if} in {det['model_dir']}")
    top = sorted(rf["importances"].items(), key=lambda kv: -kv[1])[:5]
    log("Top Random Forest features: " + ", ".join(f"{k} {v:.2f}" for k, v in top))
    if top[0][1] > 0.5:
        log("WARNING: one feature carries more than half of the importance. The model may only have memorised the simulator.")
    return v_rf, v_if


if __name__ == "__main__":
    train_and_save(sys.argv[1] if len(sys.argv) > 1 else None)
