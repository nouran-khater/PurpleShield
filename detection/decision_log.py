"""Every detection decision is appended to logs/decisions.jsonl: what was scored, the result and why."""
import json
import os
import threading
import time


class DecisionLog:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        folder = os.path.dirname(path)
        if folder:
            os.makedirs(folder, exist_ok=True)

    def append(self, result: dict, action: str = "none"):
        """result = what pipeline.score() returned. action = what was done about it (Phase 5)."""
        record = {"timestamp": time.time(), "action": action, **result}
        with self.lock:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
        return record
