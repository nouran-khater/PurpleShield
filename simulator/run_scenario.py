"""Runs ONE scenario and writes the run metadata that labels the data.

    python -m simulator.run_scenario fast_encrypt --run-id fast_encrypt-r1 --seed 1

Timeline of a run (all inside test_area/sim_runs/<run_id>/):
   setup (create files, decoys) -> settle 10 s -> ACTIVITY (the labelled part) -> 3 s tail -> cleanup
Metadata: datasets/runs/<run_id>.json  (see docs/PHASE3.md). The agent must be running (python -m agent.main).
"""
import argparse
import json
import os
import random
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import psutil                                                           # noqa: E402

from agent.config import load_config                                    # noqa: E402
from simulator import attack_sim, benign                                # noqa: E402
from simulator.files import make_decoys, make_victim_files              # noqa: E402
from simulator.scenarios import BY_ID, sample_params                    # noqa: E402

SETTLE_SECONDS = 10.0       # must be longer than detection.new_file_grace_seconds
TAIL_SECONDS = 3.0          # lets the agent write its queue before we delete everything


def agent_running():
    for p in psutil.process_iter(["cmdline"]):
        if any("agent.main" in str(a) for a in (p.info.get("cmdline") or [])):
            return True
    return False


def _assert_inside(path, base):
    path, base = os.path.realpath(path), os.path.realpath(base)
    if not (path == base or path.startswith(base + os.sep)):
        raise RuntimeError(f"refusing to work outside {base}: {path}")


def _rmtree(path):
    for _ in range(5):
        shutil.rmtree(path, ignore_errors=True)
        if not os.path.exists(path):
            return
        time.sleep(0.5)


def run(scenario_id, run_id=None, seed=None, time_scale=1.0, cfg=None, settle=SETTLE_SECONDS, log=print):
    sc = BY_ID[scenario_id]
    cfg = cfg or load_config()
    seed = int(time.time()) % 100000 if seed is None else seed
    run_id = run_id or f"{scenario_id}-{seed}"
    rng = random.Random(seed)
    p = sample_params(sc["params"], rng)
    test_area = cfg["watch_paths"][0]
    work = os.path.join(test_area, "sim_runs", run_id)
    _assert_inside(work, test_area)
    runs_dir = os.path.join(cfg["detection"]["dataset_dir"], "runs")
    os.makedirs(runs_dir, exist_ok=True)
    os.makedirs(work, exist_ok=True)

    t_start = time.time()
    decoys, victims, existing = [], [], None
    runner = sc["runner"]
    if runner in ("attack", "theft"):                                    # ---- setup
        if p.get("decoys") or runner == "attack":
            decoys = make_decoys(work, rng)
        n = p.get("files") or (p["burst_files"] * p["bursts"])
        victims = make_victim_files(work, n, rng, size_kb=p.get("size_kb", (2, 200)))
    else:
        existing = benign.prepare_existing_files(runner.split(":")[1], work, p, rng)
    log(f"[{run_id}] setup done ({len(victims) or len(existing or [])} files); settling {settle:.0f} s")
    time.sleep(settle)

    activity_start = time.time()                                         # ---- the labelled activity
    if runner == "attack":
        targets = victims + (decoys if p.get("decoys") else [])
        touched = attack_sim.run_attack(targets, p, rng, time_scale, noise_dir=os.path.join(work, "noise"), seed=seed)
    elif runner == "theft":
        archive = os.path.join(work, "export_backup.zip")
        import zipfile
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_STORED) as z:     # reading is invisible to the agent
            for path in victims:
                z.write(path, os.path.basename(path))
                time.sleep(0.03)                                   # a real archive takes a while to write
        touched = len(victims)
    else:
        touched = benign.WORKLOADS[runner.split(":")[1]](work, p, rng, time_scale, existing)
    activity_end = time.time()
    time.sleep(TAIL_SECONDS)

    cleanup_start = time.time()                                          # ---- cleanup
    _rmtree(work)
    meta = {"run_id": run_id, "scenario_id": scenario_id, "kind": sc["kind"], "holdout": sc["holdout"],
            "start": t_start, "activity_start": activity_start, "activity_end": activity_end,
            "cleanup_start": cleanup_start, "files_touched": touched, "decoy_paths": decoys,
            "seed": seed, "time_scale": time_scale, "params": {k: v for k, v in p.items()}}
    with open(os.path.join(runs_dir, f"{run_id}.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2, default=str)
    log(f"[{run_id}] done: activity {activity_end - activity_start:.1f} s, {touched} files")
    return meta


def main():
    ap = argparse.ArgumentParser(description="Run one PurpleShield scenario (inside the VM only)")
    ap.add_argument("scenario", help="scenario id (python -m simulator.scenarios lists them)")
    ap.add_argument("--run-id")
    ap.add_argument("--seed", type=int)
    ap.add_argument("--time-scale", type=float, default=1.0, help="multiplies pauses and gaps (0.3 = faster)")
    ap.add_argument("--no-agent-check", action="store_true")
    a = ap.parse_args()
    if a.scenario not in BY_ID:
        sys.exit(f"unknown scenario '{a.scenario}'. Known: {', '.join(BY_ID)}")
    if not a.no_agent_check and not agent_running():
        sys.exit("[!] The agent is not running. Start it first:  python -m agent.main")
    run(a.scenario, a.run_id, a.seed, a.time_scale)


if __name__ == "__main__":
    main()
