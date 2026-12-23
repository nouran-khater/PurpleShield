import os, time, uuid, queue, threading, traceback
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from agent.entropy import file_entropy

ACTIONS = {"created", "modified", "deleted", "moved"}


def _norm(p):
    return os.path.normcase(os.path.abspath(p))


def is_ignored(path, ignore_list):
    """Self-Filter. ignore_list must already be normalised with _norm().
    Matches the folder itself or anything inside it, but NOT look-alikes
    (so '...\\agent' ignores '...\\agent\\x.py' but not '...\\agent2')."""
    p = _norm(path)
    return any(p == i or p.startswith(i + os.sep) for i in ignore_list)


class Handler(FileSystemEventHandler):
    """v2 changes:
    - on_any_event() is fast: filter + debounce + enqueue (timestamp = arrival time).
    - a worker thread does the slow part (size, attribution, writing).
    - events carry 'logged_at' so lag = logged_at - timestamp can be measured.
    """

    def __init__(self, store, procmon, cfg):
        self.store, self.procmon = store, procmon
        self.debounce = cfg["debounce_seconds"]
        self.ignore = [_norm(p) for p in cfg["self_ignore"]]
        self.last_modify = {}
        self._last_prune = time.time()
        ent = cfg.get("entropy", {}) or {}
        self.entropy_on = ent.get("enabled", True)
        self.entropy_bytes = ent.get("sample_bytes", 16384)
        self.entropy_min_size = ent.get("min_size", 1024)
        self.entropy_skip = {e.lower() for e in ent.get("skip_extensions", [])}
        self.q = queue.Queue(maxsize=cfg.get("queue_max", 20000))
        self.dropped = 0
        self._stop = False
        self._worker = threading.Thread(target=self._work, daemon=True)
        self._worker.start()

    def backlog(self):
        return self.q.qsize()

    def _prune(self, now):
        if now - self._last_prune > 60:
            self.last_modify = {k: v for k, v in self.last_modify.items() if now - v < 60}
            self._last_prune = now

    def on_any_event(self, ev):
        if ev.is_directory or ev.event_type not in ACTIONS:
            return
        path = ev.src_path
        dest = getattr(ev, "dest_path", None) or None
        if is_ignored(path, self.ignore) or (dest and is_ignored(dest, self.ignore)):
            return
        now = time.time()
        if ev.event_type == "modified":
            if now - self.last_modify.get(path, 0) < self.debounce:
                return
            self.last_modify[path] = now
        self._prune(now)
        try:
            self.q.put_nowait((now, ev.event_type, path, dest))
        except queue.Full:
            self.dropped += 1

    def _work(self):
        while not self._stop:
            try:
                item = self.q.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self._handle(*item)
            except Exception:
                traceback.print_exc()     # one bad event must never kill the worker
            finally:
                self.q.task_done()

    def _handle(self, ts, action, path, dest):
        final = dest or path
        try:
            size = os.path.getsize(final)
        except OSError:
            size = None
        entropy = None
        if self.entropy_on and action in ("created", "modified", "moved") and size and size >= self.entropy_min_size:
            if os.path.splitext(final)[1].lower() not in self.entropy_skip:   # already-compressed types are skipped
                entropy = file_entropy(final, self.entropy_bytes)
        proc, conf, method = (None, 0.0, "none") if action == "deleted" else self.procmon.attribute(final)
        if proc:
            proc["confidence"] = conf
            proc["method"] = method
        self.store.append({
            "schema_version": 1, "event_id": str(uuid.uuid4()), "timestamp": ts,
            "logged_at": time.time(),
            "event_type": "file", "action": action,
            "path": final, "old_path": path if dest else None,
            "filename": os.path.basename(final),
            "extension": os.path.splitext(final)[1].lower(), "size": size,
            "entropy": entropy, "process": proc})

    def stop(self, timeout=5.0):
        t0 = time.time()
        while self.q.unfinished_tasks and time.time() - t0 < timeout:
            time.sleep(0.05)
        self._stop = True


def _enlarge_windows_buffer(nbytes):
    """Windows only. watchdog reads file changes into a 64 KB buffer by default;
    a burst of events can overflow it ('some events were lost ... buffer overflow').
    A bigger buffer gives the agent more room. No effect (returns False) elsewhere."""
    try:
        from watchdog.observers import winapi        # only importable on Windows
        winapi.BUFFER_SIZE = int(nbytes)
        return True
    except Exception:
        return False


def start_file_monitor(store, procmon, cfg):
    size = cfg.get("watch_buffer_bytes", 1024 * 1024)
    if _enlarge_windows_buffer(size):
        print(f"[info] Windows watch buffer set to {int(size) // 1024} KB")
    obs = Observer()
    h = Handler(store, procmon, cfg)
    for p in cfg["watch_paths"]:
        os.makedirs(p, exist_ok=True)          # a fresh clone may not have the folder yet
        obs.schedule(h, p, recursive=True)
    obs.start()
    return obs, h
