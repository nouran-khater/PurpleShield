import json
import os
from pathlib import Path
from typing import Dict, List


EXCLUDED_DIR_NAMES = {
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
    "appdata",
    "__pycache__",
    ".git",
    "system volume information",
    "$recycle.bin",
}


def score_folder(folder_path: str, base_roots: List[str]) -> Dict:
    p = Path(folder_path)
    name_lower = p.name.lower()

    if name_lower in EXCLUDED_DIR_NAMES or any(part.lower() in EXCLUDED_DIR_NAMES for part in p.parts):
        return {
            "folder": str(p),
            "score": -100,
            "eligible": False,
            "reason": "Excluded system/protected folder",
            "file_count": 0,
            "extensions": [],
        }

    if not p.exists() or not p.is_dir():
        return {
            "folder": str(p),
            "score": -100,
            "eligible": False,
            "reason": "Folder does not exist",
            "file_count": 0,
            "extensions": [],
        }

    files = []
    extensions = set()
    try:
        for entry in os.scandir(p):
            if entry.is_file():
                files.append(entry.path)
                ext = Path(entry.name).suffix.lower().lstrip(".")
                if ext:
                    extensions.add(ext)
    except PermissionError:
        return {
            "folder": str(p),
            "score": -100,
            "eligible": False,
            "reason": "Permission denied",
            "file_count": 0,
            "extensions": [],
        }

    file_count = len(files)
    ext_count = len(extensions)

    score = 0
    reasons = []

    # 1. عدد الملفات في الفولدر
    if file_count == 0:
        score += 5
        reasons.append("empty folder (+5)")
    elif 1 <= file_count <= 5:
        score += 20
        reasons.append(f"light files ({file_count}) (+20)")
    elif 6 <= file_count <= 30:
        score += 35
        reasons.append(f"active files ({file_count}) (+35)")
    else:
        score += 25
        reasons.append(f"heavy files ({file_count}) (+25)")

    # 2. تنوع أنواع الملفات
    if ext_count >= 3:
        score += 25
        reasons.append(f"diverse types ({ext_count}) (+25)")
    elif ext_count == 2:
        score += 15
        reasons.append("2 file types (+15)")
    elif ext_count == 1:
        score += 5
        reasons.append("1 file type (+5)")

    # 3. القرب من مجلدات المستخدم الشائعة (Documents / Desktop)
    path_str_lower = str(p).lower()
    if "desktop" in path_str_lower or "documents" in path_str_lower:
        score += 20
        reasons.append("near Desktop/Documents (+20)")

    # 4. عمق المسار
    root_depths = []
    for r in base_roots:
        try:
            rel = p.relative_to(r)
            root_depths.append(len(rel.parts))
        except ValueError:
            continue

    if root_depths:
        depth = min(root_depths)
        if depth <= 2:
            score += 10
            reasons.append(f"shallow depth ({depth}) (+10)")
        elif depth >= 5:
            score -= 10
            reasons.append(f"deep path ({depth}) (-10)")

    return {
        "folder": str(p),
        "score": score,
        "eligible": score >= 20,
        "reason": ", ".join(reasons) if reasons else "baseline",
        "file_count": file_count,
        "extensions": sorted(extensions),
    }


def rank_folders(candidate_folders: List[str], base_roots: List[str], top_n: int = 3) -> List[Dict]:
    scored = [score_folder(folder, base_roots) for folder in candidate_folders]
    eligible = [item for item in scored if item["eligible"]]
    eligible.sort(key=lambda x: x["score"], reverse=True)
    return eligible[:top_n]


def save_placement_plan(ranked: List[Dict], output_path: str, mode: str = "dynamic") -> None:
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    payload = {
        "mode": mode,
        "selected_targets": ranked,
    }
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


if __name__ == "__main__":
    test_root = r"C:\PurpleShield\test_area"
    candidates = [
        r"C:\PurpleShield\test_area\decoys_demo",
        r"C:\PurpleShield\test_area\folder_a",
        r"C:\PurpleShield\test_area\folder_b",
        r"C:\PurpleShield\test_area\folder_c",
    ]

    os.makedirs(r"C:\PurpleShield\test_area\folder_a", exist_ok=True)
    os.makedirs(r"C:\PurpleShield\test_area\folder_b", exist_ok=True)
    os.makedirs(r"C:\PurpleShield\test_area\folder_c", exist_ok=True)

    # ملفات تجريبية بسيطة في كل فولدر ليصبح مؤهلاً وواقعياً في الاختبار
    sample_files = {
        r"C:\PurpleShield\test_area\folder_a\plan_a.txt": "folder a sample note",
        r"C:\PurpleShield\test_area\folder_b\notes.txt": "sample note",
        r"C:\PurpleShield\test_area\folder_b\data.csv": "a,b\n1,2",
        r"C:\PurpleShield\test_area\folder_c\audit_c.log": "sample log entry",
    }
    for fpath, content in sample_files.items():
        if not os.path.exists(fpath):
            with open(fpath, "w", encoding="utf-8") as f:
                f.write(content)

    top_folders = rank_folders(candidates, [test_root], top_n=4)
    out_file = r"C:\PurpleShield\logs\placement_plan.json"
    save_placement_plan(top_folders, out_file, mode="dynamic")

    print("Top selected folders:")
    for item in top_folders:
        print(f" - {item['folder']} | Score: {item['score']} | {item['reason']}")
    print(f"Saved plan to: {out_file}")