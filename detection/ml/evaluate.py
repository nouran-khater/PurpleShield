"""Compares Rules vs Isolation Forest vs Random Forest with REAL numbers and writes docs/EVALUATION_RESULTS.md.

    python -m detection.ml.evaluate [datasets/dataset.csv]

Two evaluations, both honest about leakage:
  A) Leave-one-scenario-out cross-validation on non-holdout data (every scenario is predicted by models that never saw it).
  B) The HOLDOUT scenarios (never used to train or choose anything): train on everything else, test once.
Metrics: precision, recall, F1, ROC-AUC (window level) and, per scenario, run-level detection, time to detect and
files already affected when the first alert fired. Targets from the playbook: detection above 95 percent,
false positives below 2 percent.
"""
import os
import sys

import numpy as np
import pandas as pd
from sklearn.metrics import f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import LeaveOneGroupOut

from agent.config import load_config
from detection.features import FEATURE_NAMES
from detection.ml import data, train_isolation_forest as tif, train_random_forest as trf
from detection.pipeline import combine_risk
from detection.rules import rule_score


def rules_risk(df, cfg):
    return np.array([rule_score({f: row[f] for f in FEATURE_NAMES}, cfg)[0] for _, row in df.iterrows()])


def ensemble_risk(df, rules, rf, ml_cfg):
    """Exactly what the pipeline does for each window."""
    recs = df[FEATURE_NAMES].to_dict("records")
    return np.array([combine_risk(f, r, p, ml_cfg) for f, r, p in zip(recs, rules, rf)])


def metrics(y, score, thr):
    pred = (score >= thr).astype(int)
    auc = roc_auc_score(y, score) if len(set(y)) > 1 else float("nan")
    neg = (y == 0).sum()
    return dict(precision=precision_score(y, pred, zero_division=0), recall=recall_score(y, pred, zero_division=0),
                f1=f1_score(y, pred, zero_division=0), auc=auc, fpr=float(((pred == 1) & (y == 0)).sum() / neg) if neg else float("nan"))


def cv_scores(tr, cfg, features=FEATURE_NAMES):
    """Out-of-fold scores: every window is scored by models trained on OTHER scenarios only."""
    ml = cfg["detection"]["ml"]
    rf, iso, iso_thr = np.zeros(len(tr)), np.zeros(len(tr)), np.zeros(len(tr))
    tr = tr.reset_index(drop=True)
    for train_idx, test_idx in LeaveOneGroupOut().split(tr, tr["label"], groups=tr["scenario_id"]):
        a, b = tr.iloc[train_idx], tr.iloc[test_idx]
        rf[test_idx] = trf.attack_probability(trf.fit(a, ml, features), b)
        bundle = tif.fit(a[a["label"] == 0], ml, features)
        iso[test_idx] = tif.anomaly_scores(bundle, b)
        iso_thr[test_idx] = bundle["threshold"]
    return rf, iso, iso_thr


def run_summary(df, flags):
    """Per run: detected? seconds from activity start to the end of the first alert window, files affected by then."""
    rows = []
    d = df.assign(flag=flags)
    for run_id, g in d.groupby("run_id"):
        g = g.sort_values("window_start")
        kind, sid = g["kind"].iloc[0], g["scenario_id"].iloc[0]
        fl = g[g["flag"]]
        if kind == "attack":
            act = g[g["label"] == 1]
            hit = fl[fl["label"] == 1]
            rows.append(dict(run_id=run_id, scenario_id=sid, kind=kind, detected=len(hit) > 0,
                             ttd=float(hit["window_end"].iloc[0] - act["window_start"].min()) if len(hit) else np.nan,
                             lost=int(hit["affected_so_far"].iloc[0]) if len(hit) else int(g["affected_so_far"].max())))
        else:
            rows.append(dict(run_id=run_id, scenario_id=sid, kind=kind, detected=len(fl) > 0, ttd=np.nan, lost=np.nan))
    return pd.DataFrame(rows)


def fmt(m):
    return f"{m['precision']:.2f} | {m['recall']:.2f} | {m['f1']:.2f} | {m['auc']:.3f} | {100 * m['fpr']:.1f} %"


def scenario_table(df, flag_sets):
    out = ["| scenario | kind | runs | " + " | ".join(f"{n}: detected / time (s) / files affected" for n in flag_sets) + " |",
           "|---|---|---|" + "---|" * len(flag_sets)]
    summaries = {n: run_summary(df, f) for n, f in flag_sets.items()}
    first = next(iter(summaries.values()))
    for sid in sorted(first["scenario_id"].unique()):
        kind = first[first["scenario_id"] == sid]["kind"].iloc[0]
        cells = []
        for n, s in summaries.items():
            g = s[s["scenario_id"] == sid]
            if kind == "attack":
                cells.append(f"{int(g['detected'].sum())}/{len(g)} / {g['ttd'].mean():.0f} / {g['lost'].mean():.0f}")
            else:
                cells.append(f"false alarms in {int(g['detected'].sum())}/{len(g)} runs")
        out.append(f"| {sid} | {kind} | {len(g)} | " + " | ".join(cells) + " |")
    return "\n".join(out)


def evaluate(csv_path=None, cfg=None, write=True, log=print):
    cfg = cfg or load_config()
    det, ml = cfg["detection"], cfg["detection"]["ml"]
    csv_path = csv_path or os.path.join(det["dataset_dir"], "dataset.csv")
    df = data.load_dataset(csv_path)
    tr, ho = data.train_rows(df).reset_index(drop=True), data.holdout_rows(df).reset_index(drop=True)
    medium = det["risk_levels"]["medium"]
    y = tr["label"].to_numpy()
    out = [f"# Evaluation results\n\nGenerated by `python -m detection.ml.evaluate` from `{os.path.basename(csv_path)}`.",
           f"Training pool: {len(tr)} windows ({int(y.sum())} attack) from {tr['run_id'].nunique()} runs and "
           f"{tr['scenario_id'].nunique()} scenarios. Holdout: {len(ho)} windows from {ho['run_id'].nunique()} runs.",
           "**The data is simulated.** These numbers describe the simulator, not real ransomware.\n"]

    # ---- A) leave-one-scenario-out
    rf, iso, iso_thr = cv_scores(tr, cfg)
    rules = rules_risk(tr, cfg)
    ens = ensemble_risk(tr, rules, rf, ml)
    out += ["## A. Cross-validation, leave-one-scenario-out (window level)\n",
            "| detector | precision | recall | F1 | ROC-AUC | false-alarm rate (benign windows) |", "|---|---|---|---|---|---|",
            f"| Rules (risk >= {medium}) | {fmt(metrics(y, rules, medium))} |",
            f"| Isolation Forest | {fmt(metrics(y, iso - iso_thr + 0.5, 0.5))} |",
            f"| Random Forest (p >= {ml['rf_threshold']}) | {fmt(metrics(y, rf, ml['rf_threshold']))} |",
            f"| Ensemble ({ml.get('ensemble', 'min')} of rules and RF, >= {medium}) | {fmt(metrics(y, ens, medium))} |", ""]
    flags = {"Rules": rules >= medium, "RF": rf >= ml["rf_threshold"], "Ensemble": ens >= medium}
    out += ["### Per scenario (run level)\n", scenario_table(tr, flags), ""]

    # ---- one-feature-decides-everything checks
    final = trf.fit(tr, ml)
    top = sorted(final["importances"].items(), key=lambda kv: -kv[1])[:6]
    out += ["## Random Forest feature importance\n", ", ".join(f"`{k}` {v:.2f}" for k, v in top) + "\n"]
    reduced = [f for f in FEATURE_NAMES if f not in ("honeypot_hits", "shadow_copy_indicator")]
    rf2, _, _ = cv_scores(tr, cfg, reduced)
    out += ["### Ablation: Random Forest WITHOUT honeypot_hits and shadow_copy_indicator\n",
            "| precision | recall | F1 | ROC-AUC | false-alarm rate |", "|---|---|---|---|---|",
            f"| {fmt(metrics(y, rf2, ml['rf_threshold']))} |", ""]

    # ---- B) holdout
    if len(ho) and ho["label"].nunique() > 1:
        yh = ho["label"].to_numpy()
        rf_b = trf.fit(tr, ml)
        iso_b = tif.fit(tr[tr["label"] == 0], ml)
        rules_h = rules_risk(ho, cfg)
        rf_h = trf.attack_probability(rf_b, ho)
        iso_h = tif.anomaly_scores(iso_b, ho)
        ens_h = ensemble_risk(ho, rules_h, rf_h, ml)
        out += ["## B. Holdout scenarios (never used for training or tuning)\n",
                "| detector | precision | recall | F1 | ROC-AUC | false-alarm rate |", "|---|---|---|---|---|---|",
                f"| Rules | {fmt(metrics(yh, rules_h, medium))} |",
                f"| Isolation Forest | {fmt(metrics(yh, iso_h - iso_b['threshold'] + 0.5, 0.5))} |",
                f"| Random Forest | {fmt(metrics(yh, rf_h, ml['rf_threshold']))} |",
                f"| Ensemble | {fmt(metrics(yh, ens_h, medium))} |", "",
                scenario_table(ho, {"Rules": rules_h >= medium, "RF": rf_h >= ml["rf_threshold"], "Ensemble": ens_h >= medium}), ""]
    else:
        out += ["## B. Holdout\n", "No labelled holdout windows (run the holdout scenarios first).\n"]

    # ---- suspicious (possible data theft): rules only
    sus = df[df["label"] == -1].reset_index(drop=True)
    if len(sus):
        r = rules_risk(sus, cfg)
        per_run = sus.assign(risk=r).groupby("run_id")["risk"].max()
        out += ["## Suspicious scenarios (rules only; not part of the ML numbers)\n",
                f"`possible_data_theft`: {int((per_run >= medium).sum())} of {len(per_run)} runs reached at least "
                f"'medium' (max risk per run: {', '.join(f'{v:.2f}' for v in per_run)}). Reading files is invisible to the "
                "agent; only the archive is seen, so the alert says POSSIBLE data staging.\n"]
    text = "\n".join(out)
    if write:
        path = os.path.join(os.path.dirname(os.path.dirname(csv_path)), "docs", "EVALUATION_RESULTS.md")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        log(f"Wrote {path}")
    log(text)
    return text


if __name__ == "__main__":
    evaluate(sys.argv[1] if len(sys.argv) > 1 else None)
