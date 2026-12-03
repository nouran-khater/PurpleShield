import argparse
import hashlib
import json
import os
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple


DEFAULT_EXCLUDED_PROCESSES = {
    "system",
    "system idle process",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "explorer.exe",
    "dwm.exe",
    "taskhostw.exe",
    "sihost.exe",
    "ctfmon.exe",
    "conhost.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "purpleshield_agent.exe",
    "honeypot_monitor.py",
}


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


def _save_json(path: str, data) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def _append_jsonl(path: str, event: dict) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False) + "\n")


def _compute_sha256(file_path: str) -> Optional[str]:
    try:
        h = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _get_running_processes(excluded_names: set) -> List[str]:
    processes = set()
    try:
        import psutil  # type: ignore

        for proc in psutil.process_iter(["name"]):
            name = (proc.info.get("name") or "").strip()
            if name and name.lower() not in excluded_names:
                processes.add(name)
        return sorted(processes)[:25]
    except Exception:
        pass

    if os.name == "nt":
        try:
            out = subprocess.check_output(
                ["tasklist", "/FO", "CSV", "/NH"],
                text=True,
                encoding="utf-8",
                errors="ignore",
            )
            for line in out.splitlines():
                parts = [p.strip('"') for p in line.split('","')]
                if parts:
                    name = parts[0].strip()
                    if name and name.lower() not in excluded_names:
                        processes.add(name)
        except Exception:
            pass

    return sorted(processes)[:25]


def _inspect_file_state(file_path: Optional[str]) -> Tuple[str, Optional[int], Optional[float], Optional[str]]:
    if not file_path or not os.path.exists(file_path):
        return ("missing", None, None, None)
    try:
        stat = os.stat(file_path)
        if not os.path.isfile(file_path):
            return ("not_a_file", None, None, None)
        sha = _compute_sha256(file_path)
        return ("present", stat.st_size, stat.st_mtime, sha)
    except OSError:
        return ("unreadable", None, None, None)


def _find_relocated_file(expected_path: Optional[str], expected_sha: Optional[str], search_roots: List[str]) -> Optional[str]:
    if not expected_path:
        return None
    target_name = Path(expected_path).name.lower()

    for root in search_roots:
        if not root or not os.path.exists(root):
            continue
        for current_root, _, files in os.walk(root):
            for fname in files:
                full_path = os.path.join(current_root, fname)
                if fname.lower() == target_name:
                    return full_path
                if expected_sha:
                    sha = _compute_sha256(full_path)
                    if sha and sha == expected_sha:
                        return full_path
    return None


def _print_instant_alert(ev: dict) -> None:
    procs = ", ".join(ev.get("observed_processes") or []) or "N/A"
    print(
        f"\n[ALERT - {ev['priority']}] Potential Attacker Activity Detected!\n"
        f"  Time    : {ev['timestamp']}\n"
        f"  Event   : {ev['event_type']}\n"
        f"  Decoy   : {ev['decoy_id']} ({ev.get('decoy_name')})\n"
        f"  Path    : {ev['path']}\n"
        f"  Procs   : {procs}\n",
        flush=True,
    )


def monitor_once(
    registry_path: str,
    events_log_path: str,
    state_cache_path: str,
    search_roots: Optional[List[str]] = None,
    excluded_processes: Optional[set] = None,
) -> dict:
    excluded = {p.lower() for p in (excluded_processes or DEFAULT_EXCLUDED_PROCESSES)}
    roots = search_roots or [r"C:\PurpleShield\test_area"]

    registry: List[dict] = _load_json(registry_path, [])
    state_cache: Dict[str, dict] = _load_json(state_cache_path, {})

    detected_events: List[dict] = []
    registry_updated = False

    for idx, item in enumerate(registry):
        decoy_id = str(item.get("id") or f"hp_{idx + 1:03d}")
        current_path = item.get("path")
        status, size, mtime, sha = _inspect_file_state(current_path)

        prev_state = state_cache.get(decoy_id)

        if status != "present":
            found_path = _find_relocated_file(
                current_path,
                (prev_state or {}).get("sha256") or item.get("sha256"),
                roots,
            )
            if found_path:
                item["previous_path"] = current_path
                item["path"] = found_path
                current_path = found_path
                status, size, mtime, sha = _inspect_file_state(current_path)
                item["status"] = "active"
                registry_updated = True

        if prev_state is None:
            state_cache[decoy_id] = {
                "path": current_path,
                "status": status,
                "size": size,
                "mtime": mtime,
                "sha256": sha,
            }
            if sha:
                item["sha256"] = sha
            if status == "present" and item.get("status") != "active":
                item["status"] = "active"
                registry_updated = True
            elif status != "present" and item.get("status") != status:
                item["status"] = status
                registry_updated = True
            continue

        prev_path = prev_state.get("path")
        path_changed = bool(current_path and prev_path and os.path.normcase(current_path) != os.path.normcase(prev_path))
        if path_changed and status == "present":
            state_cache[decoy_id] = {
                "path": current_path,
                "status": status,
                "size": size,
                "mtime": mtime,
                "sha256": sha,
            }
            item["status"] = "active"
            registry_updated = True
            continue

        event_type: Optional[str] = None
        details: Dict[str, object] = {}

        prev_status = prev_state.get("status")
        prev_size = prev_state.get("size")
        prev_mtime = prev_state.get("mtime")
        prev_sha = prev_state.get("sha256")

        if prev_status == "present" and status in ("missing", "unreadable"):
            event_type = "DECOY_MISSING_OR_DELETED"
            details = {
                "previous_path": current_path,
                "previous_size": prev_size,
                "previous_sha256": prev_sha,
            }
        elif prev_status != "present" and status == "present":
            event_type = "DECOY_RESTORED_OR_CREATED"
            details = {
                "path": current_path,
                "size": size,
                "sha256": sha,
            }
        elif status == "present":
            content_changed = bool(prev_sha and sha and prev_sha != sha)
            meta_changed = (prev_size != size) or (prev_mtime != mtime)
            if content_changed or meta_changed:
                event_type = "DECOY_MODIFIED"
                details = {
                    "path": current_path,
                    "old_size": prev_size,
                    "new_size": size,
                    "old_mtime": prev_mtime,
                    "new_mtime": mtime,
                    "old_sha256": prev_sha,
                    "new_sha256": sha,
                }

        if event_type:
            ts = _now_iso()
            active_procs = _get_running_processes(excluded)

            event_record = {
                "timestamp": ts,
                "priority": "HIGH",
                "severity": "HIGH",
                "alert_message": f"Suspicious activity ({event_type}) detected on honeypot decoy {decoy_id}",
                "event_type": event_type,
                "decoy_id": decoy_id,
                "decoy_name": item.get("name") or (Path(current_path).name if current_path else None),
                "path": current_path,
                "placement_mode": item.get("placement_mode", "static"),
                "observed_processes": active_procs,
                "details": details,
            }
            _append_jsonl(events_log_path, event_record)
            detected_events.append(event_record)

            item["status"] = "tampered_or_missing" if event_type == "DECOY_MISSING_OR_DELETED" else "active"
            if sha:
                item["sha256"] = sha
            if size is not None:
                item["size"] = size
            item["modified_at"] = ts
            item["last_interaction_at"] = ts
            item["last_event_type"] = event_type
            item["last_observed_processes"] = active_procs
            item["interaction_count"] = item.get("interaction_count", 0) + 1
            registry_updated = True

        state_cache[decoy_id] = {
            "path": current_path,
            "status": status,
            "size": size,
            "mtime": mtime,
            "sha256": sha,
        }

    if registry_updated:
        _save_json(registry_path, registry)
    _save_json(state_cache_path, state_cache)

    return {
        "checked_decoys": len(registry),
        "events_detected": len(detected_events),
        "events": detected_events,
    }


def main():
    parser = argparse.ArgumentParser(description="PurpleShield Honeypot Monitor")
    parser.add_argument(
        "--registry",
        default=r"C:\PurpleShield\logs\honeypots.json",
        help="Path to honeypots.json",
    )
    parser.add_argument(
        "--events-log",
        default=r"C:\PurpleShield\logs\honeypot_events.jsonl",
        help="Path to high-priority events log file",
    )
    parser.add_argument(
        "--state-cache",
        default=r"C:\PurpleShield\logs\monitor_state.json",
        help="Path to internal monitor baseline state",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single scan pass and exit",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=1.5,
        help="Polling interval in seconds when running continuously",
    )
    args = parser.parse_args()

    if args.once:
        summary = monitor_once(args.registry, args.events_log, args.state_cache)
        print(
            f"[Monitor Once] Checked: {summary['checked_decoys']} decoys | "
            f"High-Priority Events: {summary['events_detected']}"
        )
        for ev in summary["events"]:
            _print_instant_alert(ev)
        return

    print(
        f"[PurpleShield Live Monitor Active] Watching decoys every {args.interval}s... "
        f"Press Ctrl+C to stop.",
        flush=True,
    )
    try:
        while True:
            summary = monitor_once(args.registry, args.events_log, args.state_cache)
            for ev in summary["events"]:
                _print_instant_alert(ev)
            time.sleep(max(0.5, args.interval))
    except KeyboardInterrupt:
        print("\nHoneypot Monitor stopped cleanly.")


if __name__ == "__main__":
    main()