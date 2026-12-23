"""Random Forest: supervised attack/benign classifier.
Protection against fooling ourselves: we only ever train on NON-holdout scenarios and we validate by SCENARIO
(leave-one-scenario-out), never by row."""
from sklearn.ensemble import RandomForestClassifier

from detection.features import FEATURE_NAMES
from detection.ml.data import feature_stats


def fit(train_df, ml_cfg, features=FEATURE_NAMES):
    model = RandomForestClassifier(n_estimators=300, min_samples_leaf=2, class_weight="balanced",
                                   random_state=ml_cfg["seed"], n_jobs=1)
    model.fit(train_df[features], train_df["label"])
    imp = dict(zip(features, (float(x) for x in model.feature_importances_)))
    return {"model": model, "features": list(features), "threshold": ml_cfg["rf_threshold"],
            "importances": imp, "benign_stats": feature_stats(train_df[train_df["label"] == 0], features)}


def attack_probability(bundle, df):
    return bundle["model"].predict_proba(df[bundle["features"]])[:, 1]
