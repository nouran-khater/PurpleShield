"""Load test for the agent.

Creates N files fast, modifies each, then renames each to *.locked_test,
and measures how long the agent takes to log the LAST operation (the renames).

Run the agent first (python -m agent.main) in another window, then:
    python tools\\load_test.py --files 200   (run from the project folder)
"""
import argparse
import json
import os
import shutil
import sys
import threading
import time
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from agent.config import load_config          # noqa: E402
from simulator.files import RETRY_STATS, retry_io   # noqa: E402


def find_agent_procs():
    out = []
    for p in psutil.process_iter(["cmdline"]):
        cl = p.info.get("cmdline") or []
        if any("agent.main" in str(a) for a in cl):
            out.append(p)
    return out


class CpuSampler(threading.Thread):
    def __init__(self, procs):
        super().__init__(daemon=True)
        self.procs = procs
        self.samples = []
        self._stop_evt = threading.Event()

    def run(self):
        for p in self.procs:
            try:
                p.cpu_percent(None)
            except psutil.Error:
                pass
        while not self._stop_evt.wait(0.5):
            total = 0.0
            for p in self.procs:
                try:
                    total += p.cpu_percent(None)
                except psutil.Error:
                    pass
            self.samples.append(total)

    def stop(self):
        self._stop_evt.set()


def scan_log(log_path, folder):
    """Returns (counts_by_action, set_of_moved_paths) for events under folder."""
    folder_norm = os.path.normcase(os.path.abspath(folder))
    counts, moved = {}, set()
    if not os.path.exists(log_path):
        return counts, moved
    with open(log_path, "r", encoding="utf-8") as f:
        for line in f:
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            if e.get("event_type") != "file":
                continue
            if not os.path.normcase(e.get("path", "")).startswith(folder_norm):
                continue
            a = e.get("action")
            counts[a] = counts.get(a, 0) + 1
            if a == "moved":
                moved.add(e["path"])
    return counts, moved


def main():
    ap = argparse.ArgumentParser(description="PurpleShield agent load test")
    ap.add_argument("--files", type=int, default=200)
    cfg = load_config()
    ap.add_argument("--folder", default=str(ROOT / "test_area" / "load_test"))
    ap.add_argument("--log", default=cfg["log_path"])
    ap.add_argument("--timeout", type=float, default=120.0)
    ap.add_argument("--keep", action="store_true", help="do not delete the test folder at the end")
    a = ap.parse_args()

    procs = find_agent_procs()
    if not procs:
        print("[!] Agent is not running (no 'agent.main' process found). Start it first.")
        return
    print(f"[*] Agent found (pids: {[p.pid for p in procs]}). Files: {a.files}")

    os.makedirs(a.folder, exist_ok=True)
    sampler = CpuSampler(procs)
    sampler.start()

    t0 = time.monotonic()
    names = [os.path.join(a.folder, f"f_{i:04d}.dat") for i in range(a.files)]
    def _write(path, data):
        with open(path, "wb") as f:
            f.write(data)

    for n in names:                                   # 1) create (4 KB: big enough for the agent to measure entropy)
        retry_io(_write, n, b"original content\n" * 256)
    time.sleep(1.2)                                   # let the 1s debounce expire
    for n in names:                                   # 2) modify (looks encrypted: the agent computes its entropy)
        retry_io(_write, n, os.urandom(4096))
    for n in names:                                   # 3) rename (extension change)
        retry_io(os.rename, n, n.replace(".dat", ".locked_test"))
    t_ops_end = time.monotonic()
    ops_seconds = (t_ops_end - t0) - 1.2
    print(f"[*] Operations finished in {ops_seconds:.2f}s. Waiting for the agent to log all renames...")

    counts, moved = {}, set()
    while time.monotonic() - t_ops_end < a.timeout:
        counts, moved = scan_log(a.log, a.folder)
        if len(moved) >= a.files:
            break
        time.sleep(0.5)
    drain = time.monotonic() - t_ops_end
    sampler.stop()
    sampler.join(timeout=2)

    cpu = sampler.samples or [0.0]
    print("\n--- [Load Test Summary] ---")
    print(f"  Files                 : {a.files}")
    print(f"  Operations took       : {ops_seconds:.2f}s")
    print(f"  Renames logged        : {len(moved)} / {a.files}")
    print(f"  Time to log last op   : {drain:.2f}s  (0 = agent kept up)")
    print(f"  Events by action      : {counts}")
    print(f"  Blocked by another program (retried): {RETRY_STATS['retries']}   (should be 0; more means something held our files)")
    print(f"  Agent CPU avg / max   : {sum(cpu)/len(cpu):.1f}% / {max(cpu):.1f}%")
    print("---------------------------\n")

    if not a.keep:
        time.sleep(1.5)
        shutil.rmtree(a.folder, ignore_errors=True)


if __name__ == "__main__":
    main()
