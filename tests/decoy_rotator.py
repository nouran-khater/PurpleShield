import json
import os
import random
import shutil
from datetime import datetime
from pathlib import Path
from typing import List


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


def _rotation_priority_key(item: dict):
    # الأولوية للي لم يُدوَّر من قبل، ثم الأقدم في آخر تدوير، ثم الأقل في عدد مرات التدوير
    last_rot = item.get("last_rotated_at")
    never_rotated = 0 if not last_rot else 1
    rot_count = item.get("rotation_count", 0)
    jitter = random.random()
    return (never_rotated, rot_count, last_rot or "", jitter)


def rotate_decoys(
    registry_path: str,
    plan_path: str,
    max_rotations: int = 2,
) -> dict:
    registry: List[dict] = _load_json(registry_path, [])
    plan: dict = _load_json(plan_path, {})
    selected_targets = plan.get("selected_targets", [])

    target_folders = [t.get("folder") for t in selected_targets if t.get("folder")]
    rotated_items = []

    # نأخذ الملفات الموجودة فعلياً ونرتبها بحيث نبدأ باللي لم يُدوَّر أو الأقدم تدوير
    existing_items = [item for item in registry if item.get("path") and os.path.exists(item["path"])]
    candidates = sorted(existing_items, key=_rotation_priority_key)

    for item in candidates:
        if len(rotated_items) >= max_rotations:
            break

        old_path = item["path"]
        current_dir = str(Path(old_path).parent)

        # نختار فولدر هدف مختلف عن الفولدر الحالي بشكل عشوائي من المتاح
        other_dirs = [d for d in target_folders if os.path.normcase(d) != os.path.normcase(current_dir)]
        if other_dirs:
            dest_dir = random.choice(other_dirs)
        elif target_folders:
            dest_dir = random.choice(target_folders)
        else:
            dest_dir = current_dir

        os.makedirs(dest_dir, exist_ok=True)
        new_path = os.path.join(dest_dir, Path(old_path).name)

        if os.path.normcase(old_path) != os.path.normcase(new_path):
            if os.path.exists(new_path):
                stem = Path(new_path).stem
                suffix = Path(new_path).suffix
                stamp = datetime.now().strftime("%H%M%S")
                new_path = os.path.join(dest_dir, f"{stem}_r{stamp}{suffix}")
            shutil.move(old_path, new_path)

        now_dt = datetime.now()
        os.utime(new_path, (now_dt.timestamp(), now_dt.timestamp()))

        item["previous_path"] = old_path
        item["path"] = new_path
        item["placement_mode"] = "dynamic"
        item["modified_at"] = now_dt.isoformat()
        item["last_rotated_at"] = now_dt.isoformat()
        item["rotation_count"] = item.get("rotation_count", 0) + 1

        rotated_items.append({
            "id": item.get("id"),
            "from": old_path,
            "to": new_path,
            "rotation_count": item["rotation_count"],
        })

    _save_json(registry_path, registry)

    return {
        "rotated_count": len(rotated_items),
        "rotated_items": rotated_items,
        "total_registry_items": len(registry),
    }


if __name__ == "__main__":
    reg_file = r"C:\PurpleShield\logs\honeypots.json"
    plan_file = r"C:\PurpleShield\logs\placement_plan.json"

    result = rotate_decoys(reg_file, plan_file, max_rotations=2)
    print(f"Rotated decoys: {result['rotated_count']} / Total in registry: {result['total_registry_items']}")
    for r in result["rotated_items"]:
        print(f" - [{r['id']}] {r['from']}  -->  {r['to']} (rotations: {r['rotation_count']})")