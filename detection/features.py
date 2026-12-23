"""Feature extractor: window -> dict of numbers (always ALL keys of FEATURE_NAMES).

Design rules learned from Phase 1/2 (docs/KNOWN_ISSUES.md):
  * count UNIQUE FILES, never raw events (one new file produces 'created' AND 'modified');
  * never use the process identity (attribution is a weak guess);
  * a 'modified' within new_file_grace_seconds after the same file's 'created' is the file being WRITTEN,
    not a change to an existing file, so it is not counted as a modification;
  * deterministic: the same window always gives the same numbers.

'_long' features look at the last long_window_seconds (the window's history) so slow attacks add up.
"""
from detection.indicators import shadow_copy_indicator, staging_archives

FEATURE_NAMES = [
    # short window
    "files_modified_unique", "files_created_unique", "files_deleted_unique", "files_renamed_unique",
    "extension_changes_unique", "extension_change_ratio", "folders_touched", "modify_rate", "rename_rate",
    "honeypot_hits", "new_processes", "events_total", "high_entropy_files",
    "shadow_copy_indicator", "data_staging_files",
    # long window
    "files_modified_unique_long", "files_renamed_unique_long", "extension_changes_unique_long",
    "high_entropy_files_long", "folders_touched_long",
]

DEFAULTS = dict(new_file_grace_seconds=8, entropy_high=7.5, staging_min_bytes=1_000_000)


def _settings(cfg):
    sec = (cfg.get("detection", cfg) if cfg else {}) or {}
    return {**DEFAULTS, **{k: sec[k] for k in DEFAULTS if k in sec}}


def _norm(p):
    return (p or "").replace("\\", "/").lower()


def _dirname(p):
    return p.rsplit("/", 1)[0] if "/" in p else ""


def _ext(p):
    name = p.rsplit("/", 1)[-1]
    i = name.rfind(".")
    return name[i:] if i > 0 else ""


def annotate(events, decoy_paths=None, cfg=None):
    """One dict per FILE event, with the derived flags the features and the evaluation use. events: sorted by time."""
    c = _settings(cfg)
    decoys = {_norm(p) for p in (decoy_paths or [])}
    created_at, out = {}, []
    for e in events:
        if e.get("event_type") != "file":
            continue
        act, ts = e.get("action"), e["timestamp"]
        path = _norm(e.get("path"))
        old = _norm(e.get("old_path"))
        if act == "created":
            created_at[path] = ts
        real_mod = act == "modified" and not (path in created_at and ts - created_at[path] <= c["new_file_grace_seconds"])
        ext_changed = act == "moved" and bool(old) and _ext(old) != _ext(path)
        hit = bool(e.get("honeypot")) and act != "created"
        hit = hit or ((path in decoys or old in decoys) and (real_mod or act in ("deleted", "moved")))
        ent = e.get("entropy")
        out.append(dict(ts=ts, act=act, path=path, dir=_dirname(path), real_mod=real_mod, ext_changed=ext_changed,
                        hit=hit, high_entropy=ent is not None and ent >= c["entropy_high"],
                        affects_existing=real_mod or act in ("moved", "deleted")))
    return out


def _aggregate(ann):
    s = lambda pred: {a["path"] for a in ann if pred(a)}
    return dict(
        modified=s(lambda a: a["real_mod"]), created=s(lambda a: a["act"] == "created"),
        deleted=s(lambda a: a["act"] == "deleted"), renamed=s(lambda a: a["act"] == "moved"),
        ext=s(lambda a: a["ext_changed"]), hits=s(lambda a: a["hit"]), hi_ent=s(lambda a: a["high_entropy"]),
        folders={a["dir"] for a in ann},
    )


def extract_features(window, decoy_paths=None, cfg=None):
    c = _settings(cfg)
    secs = max(1e-9, window.end - window.start)
    hist = sorted(window.history or window.events, key=lambda e: e["timestamp"])
    ann = annotate(hist, decoy_paths, cfg)
    short_ann = [a for a in ann if a["ts"] >= window.start]
    sh, lg = _aggregate(short_ann), _aggregate(ann)
    short_ev = [e for e in hist if e["timestamp"] >= window.start]
    renamed = len(sh["renamed"])
    f = {
        "files_modified_unique": len(sh["modified"]), "files_created_unique": len(sh["created"]),
        "files_deleted_unique": len(sh["deleted"]), "files_renamed_unique": renamed,
        "extension_changes_unique": len(sh["ext"]), "extension_change_ratio": len(sh["ext"]) / renamed if renamed else 0.0,
        "folders_touched": len(sh["folders"]), "modify_rate": len(sh["modified"]) / secs, "rename_rate": renamed / secs,
        "honeypot_hits": len(sh["hits"]),
        "new_processes": sum(1 for e in short_ev if e.get("event_type") == "process" and e.get("action") == "started"),
        "events_total": len(window.events), "high_entropy_files": len(sh["hi_ent"]),
        "shadow_copy_indicator": 1.0 if shadow_copy_indicator(short_ev) else 0.0,
        "data_staging_files": len(staging_archives(short_ev, c["staging_min_bytes"])),
        "files_modified_unique_long": len(lg["modified"]), "files_renamed_unique_long": len(lg["renamed"]),
        "extension_changes_unique_long": len(lg["ext"]), "high_entropy_files_long": len(lg["hi_ent"]),
        "folders_touched_long": len(lg["folders"]),
    }
    return {k: float(f[k]) for k in FEATURE_NAMES}
