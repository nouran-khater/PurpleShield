"""THE interface other phases call:   score(window) -> dict   (contract frozen)

    risk          float 0..1
    level         "unknown" | "low" | "medium" | "high" | "critical"
    reasons       list[str]   rules that fired, the ML verdict and its main features
    features      dict[str, float]
    window        {"start", "end", "n_events"}
    detector      "rules" | "ensemble"
    model_version str | None  (Random Forest version, None when running on rules only)

Decision logic (combine_risk): both detectors must agree, so the risk is min(rules risk, Random Forest probability);
chosen on cross-validation, where max() tripled the false alarms. Strong standalone indicators (a decoy file touched,
a shadow-copy deletion command) bypass the agreement rule and use max(): they are early warnings by design.
The Isolation Forest never changes the risk; it only adds a reason when the window is unusual compared with normal activity.
Without trained models everything still works on the rules alone.
"""
from agent.config import load_config
from detection.features import FEATURE_NAMES, extract_features
from detection.rules import level_from_risk, rule_score

_ENGINE = None


def combine_risk(features, rules_risk, rf_probability, ml_cfg):
    """Final risk from the rules and the Random Forest (None = no model, rules only). Mode: detection.ml.ensemble."""
    if rf_probability is None:
        return rules_risk
    if any(features.get(f, 0) > 0 for f in ml_cfg.get("strong_features", [])):
        return max(rules_risk, rf_probability)
    mode = ml_cfg.get("ensemble", "min")
    if mode == "max":
        return max(rules_risk, rf_probability)
    if mode == "mean":
        return (rules_risk + rf_probability) / 2
    return min(rules_risk, rf_probability)


class Engine:
    def __init__(self, cfg=None, use_ml=True):
        self.cfg = cfg or load_config()
        self.det = self.cfg["detection"]
        self.rf = self.iso = None
        self.rf_meta = self.iso_meta = None
        if use_ml:
            self._load_models()

    def _load_models(self):
        try:
            from detection.ml.registry import load_model
        except ImportError:
            return                                   # ML libraries not installed: rules only
        for name in ("rf", "iforest"):
            try:
                obj, meta = load_model(name, self.det["model_dir"], expect_features=FEATURE_NAMES)
            except (FileNotFoundError, ValueError, ImportError, OSError):
                continue
            if name == "rf":
                self.rf, self.rf_meta = obj, meta
            else:
                self.iso, self.iso_meta = obj, meta

    def _row(self, features, names):
        import pandas as pd
        return pd.DataFrame([[features[n] for n in names]], columns=names)

    def score(self, window, decoy_paths=None):
        feats = extract_features(window, decoy_paths, self.cfg)
        risk, reasons = rule_score(feats, self.cfg)
        detector, version, p = "rules", None, None
        if self.rf is not None:
            names = self.rf["features"]
            p = float(self.rf["model"].predict_proba(self._row(feats, names))[0][1])
            if p >= self.det["ml"]["rf_threshold"]:
                reasons.append(f"random_forest: attack probability {p:.2f}"
                               + self._top_features(feats, self.rf))
            detector, version = "ensemble", self.rf_meta["version"]
        if self.iso is not None:
            names = self.iso["features"]
            a = float(-self.iso["model"].score_samples(self._row(feats, names))[0])
            if a > self.iso["threshold"]:
                reasons.append(f"isolation_forest: unusual window (anomaly {a:.3f} > {self.iso['threshold']:.3f})")
            detector = "ensemble"
        risk = round(min(1.0, combine_risk(feats, risk, p, self.det["ml"])), 4)
        level = level_from_risk(risk, self.cfg)
        if not reasons:
            reasons = ["nothing suspicious in this window"]
        return {"risk": risk, "level": level, "reasons": reasons, "features": feats,
                "window": {"start": window.start, "end": window.end, "n_events": len(window.events)},
                "detector": detector, "model_version": version}

    @staticmethod
    def _top_features(feats, rf):
        stats, imp = rf.get("benign_stats", {}), rf.get("importances", {})
        scored = []
        for n, v in feats.items():
            mean, std = stats.get(n, (0.0, 1.0))
            z = max(0.0, (v - mean) / (std + 1e-9))
            scored.append((imp.get(n, 0.0) * min(z, 10.0), n, v))
        top = [f"{n}={v:g}" for s, n, v in sorted(scored, reverse=True)[:3] if s > 0]
        return f" (main features: {', '.join(top)})" if top else ""


def score(window, decoy_paths=None) -> dict:
    global _ENGINE
    if _ENGINE is None:
        _ENGINE = Engine()
    return _ENGINE.score(window, decoy_paths)


def reset_engine():
    global _ENGINE
    _ENGINE = None
