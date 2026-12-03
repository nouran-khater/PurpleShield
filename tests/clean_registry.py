import argparse
import hashlib
import json
import os
from pathlib import Path
from typing import Dict, List, Optional


def _sha256(path: str) -> Optional[str]:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate and deduplicate honeypots.json paths")
    parser.add_argument(
        "--registry",
        default=r"C:\PurpleShield\logs\honeypots.json",
        help="Path to honeypots.json",
    )
    parser.add_argument(
        "--state-cache",
        default=r"C:\PurpleShield\logs\monitor_state.json",
        help="Path to monitor_state.json",
    )
    args = parser.parse_args()

    if not os.path.exists(args.registry):
        print(f"[Error] Registry not found: {args.registry}")
        return

    with open(args.registry, "r", encoding="utf-8") as f:
        items: List[dict] = json.load(f)

    seen_paths = set()
    cleaned: List[dict] = []
    removed_duplicates = 0
    missing_count = 0

    for idx, item in enumerate(items, start=1):
        p = item.get("path")
        norm_p = os.path.normcase(os.path.abspath(p)) if p else ""

        if not p or not os.path.exists(p) or not os.path.isfile(p):
            missing_count += 1
            print(f"[Missing] {item.get('id', f'hp_{idx:03d}')} -> {p}")
            continue

        if norm_p in seen_paths:
            removed_duplicates += 1
            print(f"[Duplicate Path Removed] {item.get('id', f'hp_{idx:03d}')} -> {p}")
            continue

        seen_paths.add(norm_p)
        item["path"] = os.path.abspath(p)
        item["name"] = item.get("name") or Path(p).name
        item["status"] = "active"
        sha = _sha256(item["path"])
        if sha:
            item["sha256"] = sha
        cleaned.append(item)

    with open(args.registry, "w", encoding="utf-8") as f:
        json.dump(cleaned, f, indent=2, ensure_ascii=False)

    # نحدّث monitor_state.json عشان يبدأ من وضع نظيف ومتزامن
    new_state: Dict[str, dict] = {}
    for item in cleaned:
        did = str(item.get("id"))
        new_state[did] = {
            "path": item["path"],
            "status": "active",
            "size": os.path.getsize(item["path"]),
            "mtime": os.path.getmtime(item["path"]),
            "sha256": item.get("sha256"),
        }

    if os.path.exists(args.state_cache):
        with open(args.state_cache, "w", encoding="utf-8") as f:
            json.dump(new_state, f, indent=2, ensure_ascii=False)

    print("\n--- [Registry Cleanup Summary] ---")
    print(f"  Active Unique Decoys : {len(cleaned)}")
    print(f"  Duplicates Removed   : {removed_duplicates}")
    print(f"  Missing Skipped      : {missing_count}")
    print("----------------------------------\n")


if __name__ == "__main__":
    main()