import os
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent      # the project folder (contains config.yaml)


def _abs(p):
    """Relative paths in config.yaml are relative to the PROJECT folder (not the current directory)."""
    p = os.path.expanduser(str(p))
    return p if os.path.isabs(p) else str(ROOT / p)


def load_config(path=None):
    path = path or (ROOT / "config.yaml")
    with open(path, "r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    cfg["watch_paths"] = [_abs(p) for p in cfg["watch_paths"]]
    cfg["self_ignore"] = [_abs(p) for p in cfg["self_ignore"]]
    cfg["log_path"] = _abs(cfg["log_path"])
    det = cfg.get("detection")
    if det:                                           # Phase 3 paths
        for key in ("model_dir", "dataset_dir", "decision_log"):
            if key in det:
                det[key] = _abs(det[key])
    return cfg
