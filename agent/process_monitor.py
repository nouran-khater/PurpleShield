import os, time, threading, psutil


def _safe(fn, default=None):
    try:
        return fn()
    except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
        return default


def proc_info(p):
    return {
        "pid": p.pid,
        "name": _safe(p.name),
        "exe": _safe(p.exe),
        "cmdline": _safe(p.cmdline, []),
        "parent_pid": _safe(p.ppid),
        "start_time": _safe(p.create_time),
    }


class ProcessMonitor:
    """v3 changes (based on measurements on the real Windows VM):
    - REMOVED the 'which process has this file open' scan (p.open_files()).
      Measured: ~30 s per scan, it froze the whole agent (events were lost),
      and it never produced a hit in the real logs (0 of 49 events).
    - attribute() is now instant: it returns the 'top writer' of the last second
      as a WEAK guess (confidence guess_confidence), or nothing.
    - the guess's process info is computed once per second, not once per event.
    - known / prev_write are pruned each loop (no unbounded growth).
    """

    def __init__(self, store, interval=1.0, guess_confidence=0.2):
        self.store = store
        self.interval = interval
        self.guess_confidence = guess_confidence
        self.known = set()
        self.prev_write = {}
        self.top_writer = None
        self._top_info = None
        self._stop = False
        self._self_pid = os.getpid()

    def start(self):
        threading.Thread(target=self._loop, daemon=True).start()

    def stop(self):
        self._stop = True

    def _loop(self):
        first = True
        while not self._stop:
            seen = set()
            new_prev = {}
            best_pid, best_delta = None, 0
            for p in psutil.process_iter():
                key = (p.pid, _safe(p.create_time))
                seen.add(key)
                if key not in self.known:
                    self.known.add(key)
                    if not first:
                        self.store.append({
                            "schema_version": 1, "event_id": f"{time.time_ns()}",
                            "timestamp": time.time(), "event_type": "process",
                            "action": "started", "process": proc_info(p)})
                io = _safe(p.io_counters)
                if io:
                    prev = self.prev_write.get(p.pid, io.write_bytes)
                    delta = io.write_bytes - prev
                    new_prev[p.pid] = io.write_bytes
                    if p.pid != self._self_pid and delta > best_delta:
                        best_pid, best_delta = p.pid, delta
            self.known = seen            # prune: forget processes that are gone
            self.prev_write = new_prev
            self.top_writer = best_pid
            proc = _safe(lambda: psutil.Process(best_pid)) if best_pid else None
            self._top_info = proc_info(proc) if proc else None
            first = False
            time.sleep(self.interval)

    def attribute(self, path):
        """Returns (process_info or None, confidence, method).
        method: 'top_writer' (weak guess) | 'none'.
        The path argument is kept for the interface; it is not used any more."""
        info = self._top_info
        if info:
            return dict(info), self.guess_confidence, "top_writer"
        return None, 0.0, "none"
