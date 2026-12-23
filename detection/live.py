"""Live detector: follows logs/events.jsonl while the agent runs, scores the latest window every step and
writes every active window to logs/decisions.jsonl. Prints an alert for medium and above.

    python -m detection.live                # new events only
    python -m detection.live --replay       # start from the beginning of the current log

The agent logs about a second late, so the window ends detection.live.lag_seconds in the past.
"""
import argparse
import json
import os
import sys
import time

from agent.config import load_config
from detection.decision_log import DecisionLog
from detection.pipeline import Engine
from detection.windows import window_ending_at

ALERT_LEVELS = ("medium", "high", "critical")


def tail(path, pos):
    """Reads complete new lines from path starting at byte pos. Returns (events, new_pos). Handles rotation."""
    if not os.path.exists(path):
        return [], 0
    size = os.path.getsize(path)
    if size < pos:                                   # the file was rotated or replaced
        pos = 0
    with open(path, "rb") as f:
        f.seek(pos)
        chunk = f.read()
    last_nl = chunk.rfind(b"\n")
    if last_nl < 0:
        return [], pos
    events = []
    for line in chunk[:last_nl + 1].splitlines():
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return events, pos + last_nl + 1


def load_decoys(registry_path):
    try:
        with open(registry_path, encoding="utf-8") as f:
            return [d["path"] for d in json.load(f) if isinstance(d, dict) and d.get("path")]
    except (OSError, ValueError):
        return []


def run(cfg=None, replay=False, seconds=None, log=print):
    cfg = cfg or load_config()
    det = cfg["detection"]
    engine = Engine(cfg)
    dlog = DecisionLog(det["decision_log"])
    registry = os.path.join(os.path.dirname(cfg["log_path"]), "honeypots.json")
    pos = 0 if replay or not os.path.exists(cfg["log_path"]) else os.path.getsize(cfg["log_path"])
    events, last_alert, t0 = [], 0.0, time.time()
    log(f"[live] detector running (models: {engine.rf_meta['version'] if engine.rf_meta else 'none, rules only'}). Ctrl+C to stop.")
    try:
        while seconds is None or time.time() - t0 < seconds:
            new, pos = tail(cfg["log_path"], pos)
            events += new
            end = time.time() - det["live"]["lag_seconds"]
            if replay and events:
                end = max(e["timestamp"] for e in events) + 1
            keep_from = end - det["long_window_seconds"] - det["window_seconds"]
            events = [e for e in events if e["timestamp"] >= keep_from]
            window = window_ending_at(sorted(events, key=lambda e: e["timestamp"]), end,
                                      det["window_seconds"], det["long_window_seconds"])
            if window.events:
                result = engine.score(window, load_decoys(registry))
                dlog.append(result)
                if result["level"] in ALERT_LEVELS and time.time() - last_alert >= det["live"]["alert_cooldown_seconds"]:
                    last_alert = time.time()
                    log(f"[ALERT {result['level'].upper()}] risk={result['risk']:.2f}  " + " | ".join(result["reasons"][:3]))
            time.sleep(det["step_seconds"])
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--replay", action="store_true")
    ap.add_argument("--seconds", type=float)
    a = ap.parse_args()
    run(replay=a.replay, seconds=a.seconds)
