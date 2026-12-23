import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agent.event_store import JsonlEventStore
from agent.process_monitor import ProcessMonitor
from agent.file_monitor import is_ignored, _norm
from agent.schema import validate_event
from agent.honeypot_adapter import convert


def good_file_event():
    return {
        "schema_version": 1, "event_id": "x", "timestamp": 1.5,
        "event_type": "file", "action": "created",
        "path": "C:\\a\\b.txt", "old_path": None, "filename": "b.txt",
        "extension": ".txt", "size": 3,
        "process": {"pid": 1, "name": "p.exe", "confidence": 0.4},
    }


# ---------- EventStore ----------
def test_append_and_query_roundtrip(tmp_path):
    s = JsonlEventStore(str(tmp_path / "e.jsonl"))
    s.append(good_file_event())
    assert len(s.query()) == 1


def test_query_skips_truncated_line(tmp_path):
    p = tmp_path / "e.jsonl"
    s = JsonlEventStore(str(p))
    s.append(good_file_event())
    with open(p, "a", encoding="utf-8") as f:
        f.write('{"schema_version": 1, "event_id": "cut')   # simulated crash mid-write
    assert len(s.query()) == 1
    assert s.skipped_lines == 1


def test_rotation_never_loses_events(tmp_path):
    """Tiny limit forces several rotations inside the same second.
    Every event must survive, spread over the main file and the rotated files."""
    s = JsonlEventStore(str(tmp_path / "e.jsonl"), rotate_mb=0.0001)   # ~100 bytes
    for _ in range(8):
        s.append(good_file_event())
    files = os.listdir(tmp_path)
    assert len(files) > 1, "expected at least one rotated file"
    total = 0
    for name in files:
        with open(tmp_path / name, encoding="utf-8") as f:
            total += sum(1 for line in f if line.strip())
    assert total == 8


# ---------- Attribution ----------
def test_attribution_is_a_weak_guess_or_nothing():
    pm = ProcessMonitor(store=None, guess_confidence=0.2)
    assert pm.attribute("x") == (None, 0.0, "none")
    pm._top_info = {"pid": 5, "name": "a.exe"}
    info, conf, method = pm.attribute("x")
    assert (conf, method) == (0.2, "top_writer")
    assert info == {"pid": 5, "name": "a.exe"} and info is not pm._top_info   # a copy


# ---------- Self-Filter ----------
def test_self_filter_boundaries(tmp_path):
    agent_dir = tmp_path / "agent"
    ignore = [_norm(str(agent_dir))]
    assert is_ignored(str(agent_dir), ignore)                       # the folder itself
    assert is_ignored(str(agent_dir / "main.py"), ignore)           # inside
    assert not is_ignored(str(tmp_path / "agent2" / "x.py"), ignore)  # look-alike
    assert not is_ignored(str(tmp_path / "test_area" / "a.txt"), ignore)


# ---------- Schema ----------
def test_valid_event_passes():
    assert validate_event(good_file_event()) == []


def test_missing_schema_version_fails():
    e = good_file_event()
    del e["schema_version"]
    assert validate_event(e)


def test_timestamp_must_be_number_not_text_or_bool():
    e = good_file_event()
    e["timestamp"] = "2026-01-01T10:00:00"
    assert validate_event(e)
    e["timestamp"] = True
    assert validate_event(e)


def test_confidence_range():
    e = good_file_event()
    e["process"]["confidence"] = 1.7
    assert validate_event(e)


# ---------- Honeypot adapter ----------
def test_honeypot_event_converts_to_valid_schema():
    hp = {
        "timestamp": "2026-11-20T12:00:00.500000", "priority": "HIGH",
        "event_type": "DECOY_MODIFIED", "decoy_id": "hp_001",
        "path": "C:\\PurpleShield\\test_area\\folder_a\\Project_Notes.txt",
        "placement_mode": "static", "observed_processes": ["a.exe"],
        "details": {"new_size": 120},
    }
    ev = convert(hp)
    assert validate_event(ev) == []
    assert ev["action"] == "modified" and ev["honeypot"]["decoy_id"] == "hp_001"
    assert ev["filename"] == "Project_Notes.txt" and ev["extension"] == ".txt"


def test_unknown_honeypot_event_is_ignored():
    assert convert({"event_type": "SOMETHING_ELSE", "timestamp": "2026-01-01T00:00:00"}) is None


# ---------- Config ----------
def test_config_relative_paths_resolve_against_project_root(tmp_path):
    from agent.config import load_config, ROOT
    cfg_file = tmp_path / "c.yaml"
    cfg_file.write_text(
        "watch_paths: ['test_area']\nlog_path: 'logs/e.jsonl'\nself_ignore: ['logs']\n",
        encoding="utf-8")
    cfg = load_config(cfg_file)
    assert cfg["watch_paths"] == [str(ROOT / "test_area")]
    assert cfg["log_path"] == str(ROOT / "logs" / "e.jsonl")
    assert os.path.isabs(cfg["self_ignore"][0])


def test_default_config_loads():
    from agent.config import load_config
    cfg = load_config()
    assert os.path.isabs(cfg["log_path"]) and cfg["debounce_seconds"] == 1.0
