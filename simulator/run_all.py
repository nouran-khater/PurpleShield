"""Runs every scenario several times (different seeds) to generate the dataset.

    python -m simulator.run_all --reps 3            # full set, real speeds (about 40 minutes)
    python -m simulator.run_all --reps 1 --time-scale 0.3   # quick smoke test (slow attacks become faster: not for real data)
The agent must be running. Run metadata goes to datasets/runs/, events to logs/events*.jsonl.
"""
import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from simulator import run_scenario                       # noqa: E402
from simulator.scenarios import BY_ID, SCENARIOS         # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--only", nargs="*", help="scenario ids")
    ap.add_argument("--time-scale", type=float, default=1.0)
    ap.add_argument("--gap", type=float, default=6.0, help="seconds between runs")
    ap.add_argument("--seed-base", type=int, default=1000)
    ap.add_argument("--no-agent-check", action="store_true")
    a = ap.parse_args()
    if not a.no_agent_check and not run_scenario.agent_running():
        sys.exit("[!] The agent is not running. Start it first:  python -m agent.main")
    ids = a.only or [s["id"] for s in SCENARIOS]
    bad = [i for i in ids if i not in BY_ID]
    if bad:
        sys.exit(f"unknown scenario(s): {bad}")
    total = len(ids) * a.reps
    print(f"Running {total} runs ({len(ids)} scenarios x {a.reps}). Do not touch test_area meanwhile.")
    n, t0 = 0, time.time()
    for rep in range(1, a.reps + 1):
        for sid in ids:
            n += 1
            print(f"--- run {n}/{total}: {sid} (rep {rep}), elapsed {int(time.time() - t0)} s")
            run_scenario.run(sid, run_id=f"{sid}-r{rep}", seed=a.seed_base + rep * 100 + ids.index(sid),
                             time_scale=a.time_scale)
            time.sleep(a.gap)
    print(f"Finished {total} runs in {int(time.time() - t0)} s.")


if __name__ == "__main__":
    main()
