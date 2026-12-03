import argparse
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List


def _now_iso() -> str:
    return datetime.now().isoformat()


def _load_json(path: str, default):
    if not os.path.exists(path):
        return default
    with open(path, "r", encoding="utf-8") as f:
        try:
            return json.load(f)
        except json.JSONDecodeError:
            return default


def _count_existing_log_lines(events_log_path: str) -> int:
    if not os.path.exists(events_log_path):
        return 0
    with open(events_log_path, "r", encoding="utf-8") as f:
        return sum(1 for line in f if line.strip())


def _read_new_log_events(events_log_path: str, start_line_index: int) -> List[dict]:
    if not os.path.exists(events_log_path):
        return []
    new_events: List[dict] = []
    with open(events_log_path, "r", encoding="utf-8") as f:
        lines = [line.strip() for line in f if line.strip()]
    for line in lines[start_line_index:]:
        try:
            new_events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return new_events


def _existing_decoys(registry: List[dict]) -> List[dict]:
    valid = []
    for item in registry:
        p = item.get("path")
        if p and os.path.exists(p) and os.path.isfile(p):
            valid.append(item)
    return valid


def _backup_files(paths: List[str], backup_dir: str) -> Dict[str, str]:
    os.makedirs(backup_dir, exist_ok=True)
    mapping: Dict[str, str] = {}
    for idx, src in enumerate(paths):
        if src and os.path.exists(src) and os.path.isfile(src):
            dst = os.path.join(backup_dir, f"{idx:03d}_{Path(src).name}")
            shutil.copy2(src, dst)
            mapping[os.path.normcase(src)] = dst
    return mapping


def _restore_files(backup_map: Dict[str, str]) -> None:
    for norm_src, dst in backup_map.items():
        if os.path.exists(dst):
            os.makedirs(os.path.dirname(norm_src), exist_ok=True)
            shutil.copy2(dst, norm_src)


def _spawn_helper_process(tests_dir: str, hold_seconds: float = 1.2) -> None:
    helper_code = (
        f"import time; time.sleep({max(0.2, hold_seconds)}); print('purpleshield_sim_worker_done')"
    )
    subprocess.Popen(
        [sys.executable, "-c", helper_code],
        cwd=tests_dir,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _apply_tamper(file_path: str, mode: str, tag: str, tests_dir: str, simulate_proc: bool) -> None:
    if simulate_proc:
        _spawn_helper_process(tests_dir, hold_seconds=1.2)

    ext = Path(file_path).suffix.lower()
    ts = _now_iso()

    if mode == "encrypt_sim":
        random_bytes = os.urandom(128)
        header = f"\n[SIM_ENCRYPTED_BLOCK | {tag} | {ts}]\n".encode("utf-8")
        with open(file_path, "ab") as f:
            f.write(header + random_bytes + b"\n")
        return

    marker = f"\n[SIMULATOR_V2_TAMPER | {tag} | {ts}]\n".encode("utf-8")
    if ext == ".sqlite":
        with open(file_path, "ab") as f:
            f.write(b"--SIM_TAMPER--" + tag.encode("utf-8"))
    elif ext == ".pdf":
        with open(file_path, "ab") as f:
            f.write(b"\n% SIM_TAMPER " + tag.encode("utf-8") + b"\n")
    else:
        with open(file_path, "ab") as f:
            f.write(marker)


def _run_rotator_if_present(tests_dir: str) -> None:
    rotator_path = os.path.join(tests_dir, "decoy_rotator.py")
    if os.path.exists(rotator_path):
        print("[Simulator v2] Running decoy_rotator.py...")
        subprocess.run([sys.executable, rotator_path], cwd=tests_dir, check=False)
        time.sleep(1.0)


def run_simulation(
    registry_path: str,
    events_log_path: str,
    tests_dir: str,
    scenario: str,
    count: int,
    delay: float,
    delete_mode: bool,
    rollback: bool,
    simulate_proc: bool,
    wait_for_monitor: float,
) -> None:
    registry: List[dict] = _load_json(registry_path, [])
    decoys = _existing_decoys(registry)

    if not decoys:
        print("[Simulator v2] No existing decoy files found in registry.")
        return

    if scenario == "delete_test" and not delete_mode:
        print("[Simulator v2] delete_test requires --confirm-delete flag. Aborting safely.")
        return

    all_paths = [d.get("path") for d in decoys if d.get("path")]
    backup_dir = tempfile.mkdtemp(prefix="purpleshield_sim_bak_")
    backup_map = _backup_files(all_paths, backup_dir) if rollback else {}

    start_line_index = _count_existing_log_lines(events_log_path)
    touch_timestamps: List[float] = []
    touched_count = 0

    try:
        print(f"[Simulator v2] Starting scenario='{scenario}' | available decoys={len(decoys)}")

        if scenario in ("rotate_and_modify", "all"):
            _run_rotator_if_present(tests_dir)
            registry = _load_json(registry_path, [])
            decoys = _existing_decoys(registry)
            if rollback:
                extra_map = _backup_files([d.get("path") for d in decoys if d.get("path")], backup_dir)
                for k, v in extra_map.items():
                    backup_map.setdefault(k, v)

        effective_delay = 0.25 if scenario == "burst" else delay
        targets = random.sample(decoys, min(max(1, count), len(decoys)))

        for idx, item in enumerate(targets, start=1):
            decoy_id = item.get("id", f"hp_{idx:03d}")
            path = item.get("path")
            if not path or not os.path.exists(path):
                continue

            touch_timestamps.append(time.time())
            if scenario == "delete_test":
                print(f"  [{idx}/{len(targets)}] Deleting {decoy_id} -> {path}")
                os.remove(path)
                touched_count += 1
            else:
                mode = "encrypt_sim" if scenario == "encrypt_sim" or (scenario == "all" and idx % 2 == 0) else "modify"
                print(f"  [{idx}/{len(targets)}] Tampering ({mode}) {decoy_id} -> {path}")
                _apply_tamper(
                    file_path=path,
                    mode=mode,
                    tag=f"{scenario}#{idx}",
                    tests_dir=tests_dir,
                    simulate_proc=simulate_proc,
                )
                touched_count += 1

            if idx < len(targets) and effective_delay > 0:
                time.sleep(effective_delay)

        if wait_for_monitor > 0:
            print(f"[Simulator v2] Waiting {wait_for_monitor}s for monitor to capture events...")
            time.sleep(wait_for_monitor)

        captured = _read_new_log_events(events_log_path, start_line_index)
        detected_count = len(captured)
        missed_count = max(0, touched_count - detected_count)

        latencies = []
        for idx, ev in enumerate(captured):
            try:
                ev_ts = datetime.fromisoformat(ev["timestamp"]).timestamp()
                ref_touch = touch_timestamps[min(idx, len(touch_timestamps) - 1)] if touch_timestamps else ev_ts
                diff = max(0.0, ev_ts - ref_touch)
                latencies.append(diff)
            except Exception:
                pass

        avg_latency = f"{(sum(latencies) / len(latencies)):.2f}s" if latencies else "N/A"

        print("\n--- [Simulator v2 Summary] ---")
        print(f"  Scenario       : {scenario}")
        print(f"  Touched Files  : {touched_count}")
        print(f"  Logged Events  : {detected_count}")
        print(f"  Unmatched Diff : {missed_count}")
        print(f"  Approx Latency : {avg_latency}")
        print("------------------------------\n")

    finally:
        if rollback and backup_map:
            print("[Simulator v2] Restoring original decoy files from backup...")
            _restore_files(backup_map)
        shutil.rmtree(backup_dir, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description="PurpleShield Attack/Tamper Simulator v2 (Advanced)")
    parser.add_argument(
        "--registry",
        default=r"C:\PurpleShield\logs\honeypots.json",
        help="Path to honeypots.json",
    )
    parser.add_argument(
        "--events-log",
        default=r"C:\PurpleShield\logs\honeypot_events.jsonl",
        help="Path to honeypot_events.jsonl",
    )
    parser.add_argument(
        "--tests-dir",
        default=r"C:\PurpleShield\tests",
        help="Path to tests directory",
    )
    parser.add_argument(
        "--scenario",
        choices=["modify", "encrypt_sim", "rotate_and_modify", "burst", "delete_test", "all"],
        default="modify",
        help="Simulation scenario to run",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=3,
        help="Number of decoy files to target",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=1.5,
        help="Delay in seconds between targets",
    )
    parser.add_argument(
        "--confirm-delete",
        action="store_true",
        help="Required flag if running delete_test to delete files",
    )
    parser.add_argument(
        "--rollback",
        action="store_true",
        help="Restore original decoy file contents after simulation finishes",
    )
    parser.add_argument(
        "--simulate-proc",
        action="store_true",
        help="Spawn a short-lived helper process during tamper to test process visibility",
    )
    parser.add_argument(
        "--wait",
        type=float,
        default=2.5,
        help="Seconds to wait after actions so the live monitor can process changes",
    )
    args = parser.parse_args()

    run_simulation(
        registry_path=args.registry,
        events_log_path=args.events_log,
        tests_dir=args.tests_dir,
        scenario=args.scenario,
        count=args.count,
        delay=args.delay,
        delete_mode=args.confirm_delete,
        rollback=args.rollback,
        simulate_proc=args.simulate_proc,
        wait_for_monitor=args.wait,
    )


if __name__ == "__main__":
    main()