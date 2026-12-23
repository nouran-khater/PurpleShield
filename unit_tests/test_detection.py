"""Phase 3 tests: windows, features, rules, pipeline, simulator helpers, dataset builder, registry, live tail."""
import json
import os
import random
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agent.config import load_config
from agent.entropy import file_entropy, shannon_entropy
from agent.schema import validate_event
from detection import dataset_builder
from detection.decision_log import DecisionLog
from detection.features import FEATURE_NAMES, extract_features
from detection.indicators import data_theft_indicators, shadow_copy_indicator
from detection.live import tail
from detection.pipeline import Engine, combine_risk
from detection.rules import level_from_risk, rule_score
from detection.windows import Window, build_windows, window_ending_at
from simulator import run_scenario
from simulator.attack_sim import order_targets
from simulator.files import RETRY_STATS, make_decoys, retry_io, xor_crypt
from simulator.scenarios import BY_ID, SCENARIOS, sample_params

CFG = load_config()


def fev(ts, action, path, **kw):
    e = {"schema_version": 1, "event_id": f"{ts}-{action}-{path}", "timestamp": ts, "event_type": "file",
         "action": action, "path": path, "old_path": None, "filename": path.rsplit("/", 1)[-1],
         "extension": "", "size": 5000, "entropy": None, "process": None}
    e.update(kw)
    return e


def pev(ts, cmdline):
    return {"schema_version": 1, "event_id": f"p{ts}", "timestamp": ts, "event_type": "process", "action": "started",
            "process": {"pid": 1, "name": "x", "cmdline": cmdline}}


def win(events, start=100.0, end=110.0, history=None):
    return Window(start=start, end=end, events=events, history=history or events)


def feats(events, **kw):
    return extract_features(win(events, **kw), cfg=CFG)


# ---------------- entropy ----------------
def test_entropy_known_values(tmp_path):
    assert shannon_entropy(b"") == 0.0 and shannon_entropy(b"\x00" * 100) == 0.0
    assert shannon_entropy(bytes(range(256)) * 4) == pytest.approx(8.0)
    assert 0 < shannon_entropy(b"ab" * 50) <= 1.0
    p = tmp_path / "r.bin"
    p.write_bytes(random.Random(1).randbytes(8000))
    assert file_entropy(str(p)) > 7.9
    assert file_entropy(str(tmp_path / "missing")) is None
    (tmp_path / "empty").write_bytes(b"")
    assert file_entropy(str(tmp_path / "empty")) is None


def test_entropy_returns_none_when_the_file_cannot_be_opened(tmp_path, monkeypatch):
    import agent.entropy as ent
    p = tmp_path / "locked.bin"
    p.write_bytes(os.urandom(2000))

    def boom(path):
        raise PermissionError("locked")
    monkeypatch.setattr(ent, "_open_shared", boom)
    assert ent.file_entropy(str(p)) is None


def test_retry_io_retries_permission_errors_only():
    calls = {"n": 0}

    def flaky():
        calls["n"] += 1
        if calls["n"] < 3:
            raise PermissionError("in use")
        return "ok"
    before = RETRY_STATS["retries"]
    assert retry_io(flaky, delay=0.001) == "ok" and calls["n"] == 3 and RETRY_STATS["retries"] == before + 2
    with pytest.raises(PermissionError):
        retry_io(lambda: (_ for _ in ()).throw(PermissionError("always")), tries=2, delay=0.001)
    with pytest.raises(FileNotFoundError):                  # other errors are not retried
        retry_io(os.rename, "/nonexistent/a", "/nonexistent/b")


def test_agent_adds_entropy_to_events(tmp_path):
    from agent.file_monitor import Handler

    class Store:
        def __init__(self): self.events = []
        def append(self, e): self.events.append(e)

    class Proc:
        def attribute(self, path): return None, 0.0, "none"

    cfg = dict(CFG, self_ignore=[], debounce_seconds=1.0)
    h = Handler(Store(), Proc(), cfg)
    big, small, comp = tmp_path / "a.dat", tmp_path / "s.dat", tmp_path / "c.docx"
    big.write_bytes(random.Random(2).randbytes(5000))
    small.write_bytes(b"x" * 100)
    comp.write_bytes(random.Random(3).randbytes(5000))
    for p in (big, small, comp):
        h._handle(1.0, "modified", str(p), None)
    ent = {os.path.basename(e["path"]): e["entropy"] for e in h.store.events}
    assert ent["a.dat"] > 7.5 and ent["s.dat"] is None and ent["c.docx"] is None   # tiny and compressed types skipped
    assert all(validate_event(e) == [] for e in h.store.events)
    h.stop()


def test_schema_checks_entropy():
    e = fev(1.0, "modified", "/a/b.txt", entropy=7.9)
    e["process"] = None
    assert validate_event(e) == []
    e["entropy"] = 9.5
    assert validate_event(e)


# ---------------- windows ----------------
def test_windows_are_deterministic_and_cover_every_event():
    evs = [fev(100 + i * 0.7, "modified", f"/a/f{i}.txt") for i in range(60)]
    a, b = build_windows(evs, 10, 5, 60), build_windows(list(reversed(evs)), 10, 5, 60)
    assert [(w.start, w.end, len(w.events)) for w in a] == [(w.start, w.end, len(w.events)) for w in b]
    covered = {e["event_id"] for w in a for e in w.events}
    assert covered == {e["event_id"] for e in evs}
    assert all(set(map(id, w.events)) <= set(map(id, w.history)) for w in a)
    assert all(w.start % 5 == 0 and w.end - w.start == 10 for w in a)


def test_windows_history_is_the_long_view():
    evs = [fev(t, "modified", f"/a/{t}.txt") for t in (10, 40, 95)]
    w = [x for x in build_windows(evs, 10, 5, 60) if x.start == 90][0]
    assert [e["timestamp"] for e in w.events] == [95]
    assert [e["timestamp"] for e in w.history] == [40, 95]            # 10 s is older than 60 s: not in history


def test_window_ending_at_matches_build_windows():
    evs = [fev(100 + i, "modified", f"/a/f{i}.txt") for i in range(30)]
    w = window_ending_at(evs, 115.0, 10, 60)
    assert [e["timestamp"] for e in w.events] == [105 + i for i in range(10)]


# ---------------- features ----------------
def test_features_cover_all_names_and_count_unique_files():
    f = feats([fev(101, "modified", "/a/x.txt"), fev(102, "modified", "/a/x.txt"), fev(103, "modified", "/a/y.txt")])
    assert set(f) == set(FEATURE_NAMES) and f["files_modified_unique"] == 2 and f["events_total"] == 3


def test_modified_right_after_created_is_not_a_change_to_an_existing_file():
    new = feats([fev(100.0, "created", "/a/n.txt"), fev(100.2, "modified", "/a/n.txt")])
    assert new["files_modified_unique"] == 0 and new["files_created_unique"] == 1
    old = feats([fev(90.0, "created", "/a/n.txt"), fev(105.0, "modified", "/a/n.txt")], start=100.0, end=110.0)
    assert old["files_modified_unique"] == 1


def test_windows_style_paths_work():
    f = feats([fev(101, "moved", "C:\\Users\\a\\Docs\\x.txt.locked", old_path="C:\\Users\\a\\Docs\\x.txt"),
               fev(102, "modified", "C:\\Users\\a\\Pics\\y.png"),
               fev(103, "created", "C:\\USERS\\a\\docs\\z.txt")])
    assert f["extension_changes_unique"] == 1 and f["folders_touched"] == 2       # Docs/docs are the same folder on Windows


def test_extension_changes_and_ratio():
    f = feats([fev(101, "moved", "/a/x.txt.locked", old_path="/a/x.txt"), fev(102, "moved", "/a/y.txt", old_path="/a/z.txt")])
    assert f["files_renamed_unique"] == 2 and f["extension_changes_unique"] == 1 and f["extension_change_ratio"] == 0.5


def test_honeypot_hits_only_count_real_touches():
    decoy = "/w/!000_Passwords.txt"
    w = win([fev(80, "created", decoy), fev(105, "modified", decoy)], history=[fev(80, "created", decoy), fev(105, "modified", decoy)])
    assert extract_features(w, decoy_paths=[decoy], cfg=CFG)["honeypot_hits"] == 1
    setup = win([fev(100.0, "created", decoy), fev(100.1, "modified", decoy)])
    assert extract_features(setup, decoy_paths=[decoy], cfg=CFG)["honeypot_hits"] == 0     # creation is not a hit
    assert feats([fev(101, "modified", "/x/y.txt", honeypot={"decoy_id": "hp_1"})])["honeypot_hits"] == 1
    assert feats([fev(101, "created", "/x/y.txt", honeypot={"decoy_id": "hp_1"})])["honeypot_hits"] == 0


def test_high_entropy_counts_only_encryption_like_files():
    f = feats([fev(101, "modified", "/a/1.locked", entropy=7.9), fev(102, "modified", "/a/2.txt", entropy=4.2),
               fev(103, "modified", "/a/3.txt", entropy=None)])
    assert f["high_entropy_files"] == 1


def test_short_and_long_views():
    old = fev(60, "modified", "/a/old.txt")
    new = fev(105, "modified", "/a/new.txt")
    f = extract_features(win([new], history=[old, new]), cfg=CFG)
    assert f["files_modified_unique"] == 1 and f["files_modified_unique_long"] == 2


def test_shadow_copy_indicator_positive_and_negative():
    bad = [pev(1, ["python", "-c", "x", "vssadmin", "delete", "shadows", "/all"])]
    assert shadow_copy_indicator(bad)
    assert shadow_copy_indicator([pev(1, ["C:\\Windows\\System32\\VSSADMIN.EXE", "Delete", "Shadows", "/All"])])
    assert not shadow_copy_indicator([pev(1, ["notepad.exe", "notes.txt"]), pev(2, ["vssadmin", "list", "shadows"])])
    assert feats([pev(101, ["python", "-c", "x", "vssadmin", "delete", "shadows"])])["shadow_copy_indicator"] == 1.0
    assert feats(bad)["shadow_copy_indicator"] == 0.0            # outside the window: not counted


def test_data_staging_is_only_a_possible_indicator():
    big = fev(101, "created", "/a/export.zip", size=2_000_000)
    small = fev(102, "created", "/a/tiny.zip", size=500)
    assert feats([big, small])["data_staging_files"] == 1
    msg = data_theft_indicators([big])[0]
    assert msg.startswith("possible_") and "not proof" in msg


# ---------------- rules ----------------
def test_rules_quiet_window_has_no_risk():
    r, reasons = rule_score(feats([fev(101, "modified", "/a/x.txt")]), CFG)
    assert r == 0.0 and reasons == []


def test_rules_mass_activity_fires_with_reasons():
    evs = [fev(101 + i * 0.05, "modified", f"/a/f{i}.txt", entropy=7.9) for i in range(60)]
    evs += [fev(103 + i * 0.05, "moved", f"/a/f{i}.txt.locked", old_path=f"/a/f{i}.txt") for i in range(60)]
    r, reasons = rule_score(feats(evs), CFG)
    assert r >= CFG["detection"]["risk_levels"]["high"]
    assert any(x.startswith("mass_modify") for x in reasons) and any(x.startswith("entropy_high") for x in reasons)


def test_one_honeypot_hit_reaches_medium_but_supporting_rules_alone_do_not():
    medium = CFG["detection"]["risk_levels"]["medium"]
    hit = [fev(80, "created", "/w/!000_a.txt")]
    w = win([fev(105, "modified", "/w/!000_a.txt")], history=hit + [fev(105, "modified", "/w/!000_a.txt")])
    r, _ = rule_score(extract_features(w, ["/w/!000_a.txt"], CFG), CFG)
    assert r >= medium
    support = [fev(101 + i * 0.1, "created", f"/d{i}/f.txt") for i in range(30)] + [pev(102 + i, ["a"]) for i in range(20)]
    assert rule_score(feats(support), CFG)[0] < medium


def test_level_from_risk():
    assert [level_from_risk(r, CFG) for r in (0.0, 0.29, 0.30, 0.60, 0.85, 1.0)] == \
        ["low", "low", "medium", "high", "critical", "critical"]


# ---------------- pipeline ----------------
def test_score_contract_without_models():
    e = Engine(CFG, use_ml=False)
    r = e.score(Window(0.0, 10.0, []))
    assert set(r) == {"risk", "level", "reasons", "features", "window", "detector", "model_version"}
    assert isinstance(r["risk"], float) and 0 <= r["risk"] <= 1
    assert r["level"] in {"unknown", "low", "medium", "high", "critical"} and r["detector"] == "rules"
    assert r["window"] == {"start": 0.0, "end": 10.0, "n_events": 0} and r["model_version"] is None
    assert set(r["features"]) == set(FEATURE_NAMES)


def test_score_flags_an_attack_like_window_and_explains_it():
    evs = [fev(101 + i * 0.05, "modified", f"/a/f{i}.txt", entropy=7.95) for i in range(70)]
    r = Engine(CFG, use_ml=False).score(win(evs))
    assert r["level"] in ("high", "critical") and len(r["reasons"]) >= 2


def test_combine_risk_rules():
    ml = {"ensemble": "min", "strong_features": ["honeypot_hits", "shadow_copy_indicator"]}
    quiet = {"honeypot_hits": 0, "shadow_copy_indicator": 0}
    assert combine_risk(quiet, 0.8, None, ml) == 0.8                      # no model: rules only
    assert combine_risk(quiet, 0.8, 0.2, ml) == 0.2                       # both must agree
    assert combine_risk(quiet, 0.1, 0.9, ml) == 0.1
    assert combine_risk({"honeypot_hits": 1, "shadow_copy_indicator": 0}, 0.3, 0.1, ml) == 0.3   # decoy touched: early warning
    assert combine_risk({"honeypot_hits": 0, "shadow_copy_indicator": 1}, 0.3, 0.1, ml) == 0.3
    assert combine_risk(quiet, 0.8, 0.2, dict(ml, ensemble="max")) == 0.8
    assert combine_risk(quiet, 0.8, 0.2, dict(ml, ensemble="mean")) == pytest.approx(0.5)


def test_decision_log_appends(tmp_path):
    log = DecisionLog(str(tmp_path / "d.jsonl"))
    rec = log.append(Engine(CFG, use_ml=False).score(Window(0.0, 10.0, [])), action="none")
    assert rec["action"] == "none" and (tmp_path / "d.jsonl").read_text(encoding="utf-8").count("\n") == 1


# ---------------- registry ----------------
def test_registry_roundtrip_and_feature_mismatch(tmp_path):
    pytest.importorskip("joblib")
    from detection.ml import registry
    v = registry.save_model({"x": 1}, "rf", {"feature_names": FEATURE_NAMES}, str(tmp_path))
    obj, meta = registry.load_model("rf", str(tmp_path), expect_features=FEATURE_NAMES)
    assert obj == {"x": 1} and meta["version"] == v
    v2 = registry.save_model({"x": 2}, "rf", {"feature_names": FEATURE_NAMES}, str(tmp_path))
    assert v2 != v and registry.load_model("rf", str(tmp_path))[0] == {"x": 2}          # LATEST moved
    assert registry.load_model("rf", str(tmp_path), version=v)[0] == {"x": 1}
    with pytest.raises(ValueError):
        registry.load_model("rf", str(tmp_path), expect_features=["other"])
    with pytest.raises(FileNotFoundError):
        registry.load_model("nope", str(tmp_path))


# ---------------- simulator ----------------
def test_xor_encryption_is_reversible_and_looks_random():
    data = (b"quarterly revenue report " * 400)
    enc = xor_crypt(data)
    assert enc != data and xor_crypt(enc) == data and shannon_entropy(enc[:16384]) > 7.9


def test_catalog_is_complete_and_consistent():
    ids = [s["id"] for s in SCENARIOS]
    assert len(ids) == len(set(ids))
    for s in SCENARIOS:
        for key in ("id", "kind", "runner", "description", "params", "touches_honeypot", "expected_detect",
                    "expected_level", "holdout", "note"):
            assert key in s, f"{s['id']} misses {key}"
        assert s["kind"] in {"attack", "benign", "suspicious"}
        if s["kind"] == "benign":
            assert s["expected_detect"] is False and s["expected_level"] == "low"
        else:
            assert s["expected_detect"] is True
    assert {s["kind"] for s in SCENARIOS if s["holdout"]} == {"attack", "benign"}, "holdout needs one attack and one benign"


def test_sample_params_is_seeded_and_in_range():
    p = BY_ID["fast_encrypt"]["params"]
    a, b = sample_params(p, random.Random(5)), sample_params(p, random.Random(5))
    assert a == b and 120 <= a["files"] <= 200 and 60 <= a["fps"] <= 140 and a["new_ext"] in p["new_ext"]
    assert sample_params(p, random.Random(6)) != a
    assert a["size_kb"] == (2, 200)                       # size range is kept: a size is drawn per file


def test_alphabetical_order_puts_decoys_first(tmp_path):
    decoys = make_decoys(str(tmp_path), random.Random(1))
    others = []
    for name in ("zebra.txt", "apple.txt", "Mango.txt"):
        (tmp_path / name).write_text("x")
        others.append(str(tmp_path / name))
    ordered = order_targets(others + decoys, "alphabetical", random.Random(1))
    assert [os.path.basename(p) for p in ordered[:4]] == sorted(os.path.basename(d) for d in decoys)


def test_runs_refuse_to_work_outside_test_area(tmp_path):
    base = tmp_path / "test_area"
    base.mkdir()
    run_scenario._assert_inside(str(base / "sim_runs" / "r1"), str(base))
    with pytest.raises(RuntimeError):
        run_scenario._assert_inside(str(tmp_path / "elsewhere"), str(base))
    with pytest.raises(RuntimeError):
        run_scenario._assert_inside(str(base / ".." / "elsewhere"), str(base))


# ---------------- dataset builder ----------------
def test_dataset_builder_labels(tmp_path):
    cfg = json.loads(json.dumps(CFG))
    cfg["detection"]["dataset_dir"] = str(tmp_path / "ds")
    cfg["log_path"] = str(tmp_path / "events.jsonl")
    os.makedirs(tmp_path / "ds" / "runs")
    evs = [fev(1000 + i * 0.1, "created", f"/w/f{i}.txt") for i in range(20)]                 # setup
    evs += [fev(1030 + i * 0.1, "modified", f"/w/f{i}.txt", entropy=7.9) for i in range(20)]  # attack
    evs += [fev(1200 + i * 0.1, "modified", f"/x/g{i}.txt") for i in range(5)]                # benign run
    with open(cfg["log_path"], "w", encoding="utf-8") as f:
        f.write("\n".join(json.dumps(e) for e in evs) + "\ntruncated line without end")
    meta = lambda rid, kind, a0, a1, s, c: {"run_id": rid, "scenario_id": rid, "kind": kind, "holdout": False,
                                            "start": s, "activity_start": a0, "activity_end": a1, "cleanup_start": c,
                                            "files_touched": 20, "decoy_paths": []}
    for m in (meta("atk", "attack", 1029.0, 1033.0, 999.0, 1100.0), meta("ben", "benign", 1200.0, 1202.0, 1190.0, 1300.0),
              meta("sus", "suspicious", 1200.0, 1202.0, 1190.0, 1300.0)):
        (tmp_path / "ds" / "runs" / f"{m['run_id']}.json").write_text(json.dumps(m))
    out = dataset_builder.build_dataset(cfg, log=lambda *_: None)
    import csv
    rows = list(csv.DictReader(open(out, encoding="utf-8")))
    atk = [r for r in rows if r["run_id"] == "atk"]
    assert any(r["label"] == "1" for r in atk) and any(r["label"] == "0" for r in atk)    # setup windows stay 0
    assert all(r["label"] == "1" for r in atk if float(r["window_start"]) < 1033 and float(r["window_end"]) > 1029)
    assert {r["label"] for r in rows if r["run_id"] == "ben"} == {"0"}
    assert {r["label"] for r in rows if r["run_id"] == "sus"} == {"-1"}
    assert set(FEATURE_NAMES) <= set(rows[0])


# ---------------- live tail ----------------
def test_tail_reads_only_complete_lines_and_survives_rotation(tmp_path):
    p = str(tmp_path / "e.jsonl")
    open(p, "w").write(json.dumps(fev(1, "created", "/a")) + "\n" + '{"half": ')
    evs, pos = tail(p, 0)
    assert len(evs) == 1
    open(p, "a").write('1}\n')
    evs2, pos2 = tail(p, pos)
    assert evs2 == [{"half": 1}] and pos2 > pos
    open(p, "w").write(json.dumps(fev(2, "created", "/b")) + "\n")             # smaller file = rotated
    evs3, _ = tail(p, pos2)
    assert len(evs3) == 1 and evs3[0]["timestamp"] == 2
    assert tail(str(tmp_path / "missing"), 5) == ([], 0)


def test_config_resolves_detection_paths():
    assert os.path.isabs(CFG["detection"]["model_dir"]) and os.path.isabs(CFG["detection"]["decision_log"])
