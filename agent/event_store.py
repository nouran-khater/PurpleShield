import json, os, threading, time


class JsonlEventStore:
    """append: add an event | query: read events | rotation: close the file when it grows.

    v2 changes: query() skips corrupt/truncated lines instead of crashing,
    and counts them in self.skipped_lines.
    """

    def __init__(self, path, rotate_mb=5):
        self.path = path
        self.rotate_bytes = rotate_mb * 1024 * 1024
        self.lock = threading.Lock()
        self.skipped_lines = 0
        folder = os.path.dirname(path)
        if folder:
            os.makedirs(folder, exist_ok=True)

    def _rotated_name(self):
        """Unique name for the rotated file. If two rotations happen in the same
        second, add -1, -2 ... (os.rename on Windows refuses to overwrite)."""
        root, ext = os.path.splitext(self.path)
        stamp = int(time.time())
        n = 0
        while True:
            candidate = f"{root}.{stamp}{('-' + str(n)) if n else ''}{ext}"
            if not os.path.exists(candidate):
                return candidate
            n += 1

    def _rotate_if_needed(self):
        if os.path.exists(self.path) and os.path.getsize(self.path) >= self.rotate_bytes:
            try:
                os.rename(self.path, self._rotated_name())
            except OSError:
                pass        # could not rotate: keep appending rather than lose events

    def append(self, event: dict):
        with self.lock:
            self._rotate_if_needed()
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(event, ensure_ascii=False) + "\n")

    def query(self, event_type=None, since=None, limit=None):
        results = []
        if not os.path.exists(self.path):
            return results
        with open(self.path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    e = json.loads(line)
                except json.JSONDecodeError:
                    self.skipped_lines += 1      # truncated/corrupt line: skip, never crash
                    continue
                if event_type and e.get("event_type") != event_type:
                    continue
                if since and e.get("timestamp", 0) < since:
                    continue
                results.append(e)
        return results[-limit:] if limit else results
