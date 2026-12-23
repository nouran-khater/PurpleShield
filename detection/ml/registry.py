"""Versioned model storage:  models/<name>/<version>/model.joblib + meta.json,  models/<name>/LATEST.

load_model refuses a model whose feature list differs from the code's (a silent mismatch would give nonsense).
"""
import json
import os
import time


def save_model(obj, name, metadata, model_dir):
    import joblib
    base = os.path.join(model_dir, name)
    os.makedirs(base, exist_ok=True)
    version = time.strftime("%Y%m%d-%H%M%S")
    n = 1
    while os.path.exists(os.path.join(base, version)):
        n += 1
        version = f"{time.strftime('%Y%m%d-%H%M%S')}-{n}"
    folder = os.path.join(base, version)
    os.makedirs(folder)
    joblib.dump(obj, os.path.join(folder, "model.joblib"))
    meta = {"name": name, "version": version, "created": time.time(), **metadata}
    with open(os.path.join(folder, "meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    with open(os.path.join(base, "LATEST"), "w", encoding="utf-8") as f:
        f.write(version)
    return version


def load_model(name, model_dir, version="latest", expect_features=None):
    import joblib
    base = os.path.join(model_dir, name)
    if version == "latest":
        latest = os.path.join(base, "LATEST")
        if not os.path.exists(latest):
            raise FileNotFoundError(f"no model named '{name}' in {model_dir}")
        with open(latest, encoding="utf-8") as f:
            version = f.read().strip()
    folder = os.path.join(base, version)
    with open(os.path.join(folder, "meta.json"), encoding="utf-8") as f:
        meta = json.load(f)
    if expect_features is not None and list(meta.get("feature_names", [])) != list(expect_features):
        raise ValueError(f"model '{name}' {version} was trained with different features; retrain it")
    return joblib.load(os.path.join(folder, "model.joblib")), meta
