"""Safe ransomware simulator driven by simulator/scenarios.py.

SAFETY (non-negotiable):
  * only runs inside the isolated VM, after a Snapshot
  * only touches files it created itself inside test_area/sim_runs/<run_id>/ (checked before every run)
  * 'encrypts' with a known key (xor_crypt), so every change is reversible
  * the shadow-copy scenario starts a HARMLESS process; the real vssadmin is never run

It varies speed, order, extensions, sizes and folders per run, because a detector trained on one fixed pattern
only learns the simulator.   Children (multi-process scenario):  python -m simulator.attack_sim --child <json file>
"""
import json
import os
import random
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from simulator.files import retry_io, xor_crypt            # noqa: E402


def order_targets(paths, order, rng):
    paths = list(paths)
    if order == "alphabetical":
        return sorted(paths, key=lambda p: (os.path.dirname(p).lower(), os.path.basename(p).lower()))
    if order == "by_size":
        return sorted(paths, key=lambda p: -os.path.getsize(p))
    rng.shuffle(paths)
    return paths


def _read(path):
    with open(path, "rb") as f:
        return f.read()


def _write(path, data):
    with open(path, "wb") as f:
        f.write(data)


def encrypt_one(path, p, rng):
    """Encrypt in place and/or rename. Returns the final path. Each step is retried if another program holds the file."""
    if p.get("modify", True):
        retry_io(_write, path, xor_crypt(retry_io(_read, path)))
    if p.get("rename", True):
        ext = p.get("new_ext", ".locked")
        new = path + ext if p.get("ext_mode", "append") == "append" else os.path.splitext(path)[0] + ext
        retry_io(os.rename, path, new)
        return new
    return path


def attack_files(targets, p, rng, time_scale=1.0):
    """Process targets at the pace given by the params (fps = files per second, or gap = seconds between files)."""
    next_t = time.time()
    for path in targets:
        if not os.path.exists(path):
            continue
        encrypt_one(path, p, rng)
        if "fps" in p:
            next_t += 1.0 / max(0.1, p["fps"])
            delay = next_t - time.time()
        else:
            delay = p.get("gap", 0.0) * time_scale * rng.uniform(0.7, 1.3)
        if delay > 0:
            time.sleep(delay)


def start_fake_vssadmin():
    """HARMLESS: a sleeping python whose command line contains the text the indicator looks for (4 s, so a 1 s poll sees it)."""
    return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(4)",
                             "vssadmin", "delete", "shadows", "/all", "/quiet"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def run_attack(targets, p, rng, time_scale=1.0, noise_dir=None, seed=0):
    """Runs the attack part of a scenario. Returns the number of files attacked."""
    targets = order_targets(targets, p.get("order", "random"), rng)
    helpers = []
    if p.get("fake_vssadmin"):
        helpers.append(start_fake_vssadmin())
        time.sleep(1.5)                                    # let the process monitor see it before the burst
    noise_thread = None
    if p.get("noise") and noise_dir:
        from simulator import benign
        noise_thread = threading.Thread(target=benign.office_editing, daemon=True,
                                        args=(noise_dir, dict(files=3, saves=3, gap=2.0), random.Random(seed + 7), time_scale))
        noise_thread.start()

    if "burst_files" in p:                                 # intermittent: bursts separated by silence
        k = p["burst_files"]
        for b in range(int(p["bursts"])):
            attack_files(targets[b * k:(b + 1) * k], p, rng, time_scale)
            if b < p["bursts"] - 1:
                time.sleep(p["pause"] * time_scale)
        done = min(len(targets), k * int(p["bursts"]))
    elif p.get("children"):                                # several processes share the work
        n = int(p["children"])
        procs = []
        for i in range(n):
            share = targets[i::n]
            fd, payload = tempfile.mkstemp(suffix=".json", prefix="ps_child_")   # system temp: not watched
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"targets": share, "params": p, "seed": seed + i, "time_scale": time_scale}, f)
            procs.append(subprocess.Popen([sys.executable, "-m", "simulator.attack_sim", "--child", payload],
                                          cwd=str(ROOT)))
        for pr in procs:
            pr.wait()
        done = len(targets)
    else:
        attack_files(targets, p, rng, time_scale)
        done = len(targets)

    if noise_thread:
        noise_thread.join(timeout=60)
    for h in helpers:
        try:
            h.wait(timeout=8)
        except subprocess.TimeoutExpired:
            h.kill()
    return done


def _child_main(payload_path):
    with open(payload_path, encoding="utf-8") as f:
        job = json.load(f)
    os.remove(payload_path)
    attack_files(job["targets"], job["params"], random.Random(job["seed"]), job["time_scale"])


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--child":
        _child_main(sys.argv[2])
    else:
        print("This module is used through simulator/run_scenario.py (see README).")
