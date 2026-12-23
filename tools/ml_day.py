"""ML Day: everybody trains the SAME simple baseline on the SAME dataset and compares numbers.

    python tools\\ml_day.py [datasets\\dataset.csv]

Fixed seeds: all four of you must get identical numbers. If not, something differs (data, versions): find out why now.
"""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sklearn.linear_model import LogisticRegression                       # noqa: E402
from sklearn.metrics import classification_report, roc_auc_score          # noqa: E402
from sklearn.model_selection import GroupShuffleSplit                     # noqa: E402
from sklearn.preprocessing import StandardScaler                          # noqa: E402
from sklearn.tree import DecisionTreeClassifier, export_text              # noqa: E402

from detection.features import FEATURE_NAMES                              # noqa: E402
from detection.ml import data                                             # noqa: E402

path = sys.argv[1] if len(sys.argv) > 1 else str(ROOT / "datasets" / "dataset.csv")
df = data.train_rows(data.load_dataset(path)).reset_index(drop=True)
X, y, groups = df[FEATURE_NAMES], df["label"], df["scenario_id"]
train_idx, test_idx = next(GroupShuffleSplit(n_splits=1, test_size=0.3, random_state=42).split(X, y, groups))
print(f"{len(df)} windows, {y.sum()} attack. Train scenarios: {groups.iloc[train_idx].nunique()}, "
      f"test scenarios: {groups.iloc[test_idx].nunique()} (split BY SCENARIO, never by row)\n")
scaler = StandardScaler().fit(X.iloc[train_idx])
models = {"LogisticRegression": LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42),
          "DecisionTree(depth 4)": DecisionTreeClassifier(max_depth=4, class_weight="balanced", random_state=42)}
for name, m in models.items():
    scale = name.startswith("Logistic")              # trees do not need scaling: their rules stay in real units
    prep = scaler.transform if scale else (lambda a: a.to_numpy())
    m.fit(prep(X.iloc[train_idx]), y.iloc[train_idx])
    proba = m.predict_proba(prep(X.iloc[test_idx]))[:, 1]
    pred = (proba >= 0.5).astype(int)
    print(f"=== {name}  ROC-AUC {roc_auc_score(y.iloc[test_idx], proba):.3f}")
    print(classification_report(y.iloc[test_idx], pred, target_names=["benign", "attack"], digits=3, zero_division=0))
print("Decision tree rules (read them: do they make sense?):\n")
print(export_text(models["DecisionTree(depth 4)"], feature_names=FEATURE_NAMES))
