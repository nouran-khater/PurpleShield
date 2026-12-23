"""Rule-based detection with a risk score.

  rule_score(features, cfg) -> (risk 0..1, reasons)

Each rule adds  weight * min(1, max(short/threshold_short, long/threshold_long))  when that ratio is at least
rule_min_ratio (so noise does not add up). The risk is the sum, capped at 1. Weights and thresholds come from
config.yaml -> detection (never hard-coded). Every contribution comes with a human-readable reason.
"""

# rule name: (short feature, long feature or None, wording)
RULES = {
    "mass_modify": ("files_modified_unique", "files_modified_unique_long", "existing files modified"),
    "rename_burst": ("files_renamed_unique", "files_renamed_unique_long", "files renamed"),
    "extension_change": ("extension_changes_unique", "extension_changes_unique_long", "files changed extension"),
    "many_folders": ("folders_touched", "folders_touched_long", "folders touched"),
    "entropy_high": ("high_entropy_files", "high_entropy_files_long", "files with encryption-like content"),
    "honeypot_hit": ("honeypot_hits", None, "decoy files touched"),
    "shadow_copy_delete": ("shadow_copy_indicator", None, "shadow-copy deletion command seen"),
    "new_processes": ("new_processes", None, "new processes started"),
    "data_staging": ("data_staging_files", None, "POSSIBLE data staging: big archives created"),
}


def level_from_risk(risk, cfg):
    lv = (cfg.get("detection", cfg) or {}).get("risk_levels", {"medium": 0.30, "high": 0.60, "critical": 0.85})
    if risk >= lv["critical"]:
        return "critical"
    if risk >= lv["high"]:
        return "high"
    if risk >= lv["medium"]:
        return "medium"
    return "low"


def rule_score(features, cfg):
    det = cfg.get("detection", cfg)
    weights, thresholds = det["rule_weights"], det["rule_thresholds"]
    min_ratio = det.get("rule_min_ratio", 0.2)
    secs, long_secs = det.get("window_seconds", 10), det.get("long_window_seconds", 60)
    risk, reasons = 0.0, []
    for name, (short_key, long_key, wording) in RULES.items():
        thr_s, thr_l = (thresholds.get(name) or [1, 1])[:2]
        v_s = features.get(short_key, 0.0)
        v_l = features.get(long_key, 0.0) if long_key else 0.0
        ratio = max(v_s / thr_s if thr_s else 0.0, v_l / thr_l if thr_l and long_key else 0.0)
        if ratio < min_ratio:
            continue
        add = weights[name] * min(1.0, ratio)
        risk += add
        txt = f"{name}: {int(v_s)} {wording} in {secs} s"
        if long_key:
            txt += f" ({int(v_l)} in {long_secs} s)"
        reasons.append(f"{txt} [+{add:.2f}]")
    return min(1.0, risk), reasons
