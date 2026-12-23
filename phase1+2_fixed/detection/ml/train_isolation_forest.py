"""Isolation Forest: unsupervised. Learns what NORMAL windows look like (benign only); odd windows score high.
The alarm threshold is a percentile of the benign training scores (config: detection.ml.iforest_percentile)."""
import numpy as np
from sklearn.ensemble import IsolationForest

from detection.features import FEATURE_NAMES


def fit(benign_df, ml_cfg, features=FEATURE_NAMES):
    model = IsolationForest(n_estimators=200, contamination="auto", random_state=ml_cfg["seed"])
    model.fit(benign_df[features])
    scores = -model.score_samples(benign_df[features])
    return {"model": model, "features": list(features),
            "threshold": float(np.percentile(scores, ml_cfg["iforest_percentile"]))}


def anomaly_scores(bundle, df):
    return -bundle["model"].score_samples(df[bundle["features"]])
