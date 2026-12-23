"""Converts Pair B's honeypot events into Event Schema v1 file events.

Why: honeypot hits and normal file events should live in ONE stream with ONE format (Event Schema v1).
We deliberately drop 'observed_processes' from 'process' (it is a list of running
program names, not proof of who touched the file) and keep it under 'honeypot'.

Usage:  python -m agent.honeypot_adapter logs\\honeypot_events.jsonl logs\\honeypot_events_v1.jsonl
"""
import json
import ntpath          # logs hold Windows paths; ntpath splits them correctly on any OS
import sys
from datetime import datetime

ACTION_MAP = {
    "DECOY_MODIFIED": "modified",
    "DECOY_MISSING_OR_DELETED": "deleted",
    "DECOY_RESTORED_OR_CREATED": "created",
}


def convert(hp):
    """One honeypot event (dict) -> one schema-v1 event (dict), or None if unknown."""
    action = ACTION_MAP.get(hp.get("event_type"))
    if action is None:
        return None
    ts = datetime.fromisoformat(hp["timestamp"]).timestamp()
    path = hp.get("path") or ""
    details = hp.get("details") or {}
    size = details.get("new_size", details.get("size"))
    return {
        "schema_version": 1,
        "event_id": f"hp-{hp.get('decoy_id')}-{ts}",
        "timestamp": ts,
        "event_type": "file",
        "action": action,
        "path": path,
        "old_path": None,
        "filename": ntpath.basename(path),
        "extension": ntpath.splitext(path)[1].lower(),
        "size": size if isinstance(size, int) else None,
        "process": None,
        "honeypot": {
            "decoy_id": hp.get("decoy_id"),
            "decoy_event": hp.get("event_type"),
            "placement_mode": hp.get("placement_mode"),
            "observed_processes": hp.get("observed_processes") or [],
        },
    }


def load_honeypot_events(path):
    """Yields converted events; skips corrupt lines and unknown event types."""
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ev = convert(json.loads(line))
            except (json.JSONDecodeError, KeyError, ValueError):
                continue
            if ev:
                yield ev


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("usage: python -m agent.honeypot_adapter <honeypot_events.jsonl> <out.jsonl>")
        sys.exit(1)
    n = 0
    with open(sys.argv[2], "w", encoding="utf-8") as out:
        for ev in load_honeypot_events(sys.argv[1]):
            out.write(json.dumps(ev, ensure_ascii=False) + "\n")
            n += 1
    print(f"converted {n} events -> {sys.argv[2]}")
