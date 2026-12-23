"""Benign workloads: normal activity that must NEVER raise an alarm.

Pair B's Phase 4 Benign Suite extends this list. Each function works inside 'work' (a folder under test_area)
and returns how many files it touched. Source material that should not appear as events (an archive being
extracted, files being backed up) is created in the system temp folder, outside the watched area.
"""
import os
import random
import shutil
import tempfile
import time
import zipfile

from simulator.files import (BIN_EXT, TEXT_EXT, WORDS, log_uniform_kb, make_victim_files, random_content,
                             retry_io, semi_binary_content, text_content)


def _write_bytes(path, data, mode="wb"):
    with open(path, mode) as f:
        f.write(data)


def _pace(next_t, fps):
    next_t += 1.0 / max(0.1, fps)
    d = next_t - time.time()
    if d > 0:
        time.sleep(d)
    return next_t


def prepare_existing_files(kind, work, p, rng):
    """Files that must already exist when the activity starts (created during setup, before the settle time)."""
    if kind == "office_editing":
        return make_victim_files(work, p["files"], rng, size_kb=(5, 60), n_folders=1, text_share=0.7)
    if kind == "updater_like":
        folder = os.path.join(work, "app")
        os.makedirs(folder, exist_ok=True)
        paths = []
        for i in range(p["files"]):
            path = os.path.join(folder, f"{rng.choice(WORDS)}_{i:03d}{rng.choice(['.dll', '.exe', '.dat'])}")
            with open(path, "wb") as f:
                f.write(semi_binary_content(log_uniform_kb(*p["size_kb"], rng) * 1024, rng))
            paths.append(path)
        return paths
    if kind == "build_output":
        folder = os.path.join(work, "build")
        os.makedirs(folder, exist_ok=True)
        paths = []
        for i in range(max(10, p["files"] // 4)):
            path = os.path.join(folder, f"existing_{i:03d}.obj")
            with open(path, "wb") as f:
                f.write(semi_binary_content(log_uniform_kb(*p["size_kb"], rng) * 1024, rng))
            paths.append(path)
        return paths
    return []


def office_editing(work, p, rng, time_scale=1.0, files=None):
    os.makedirs(work, exist_ok=True)
    files = files or [os.path.join(work, f) for f in os.listdir(work) if os.path.isfile(os.path.join(work, f))]
    if not files:
        files = make_victim_files(work, p["files"], rng, size_kb=(5, 60), n_folders=1, text_share=0.7)
        time.sleep(9)                                      # past the new-file grace time
    for _ in range(int(p["saves"])):
        for path in files:
            retry_io(_write_bytes, path, (" ".join(rng.choice(WORDS) for _ in range(40)) + "\n").encode(), "ab")
            time.sleep(p["gap"] * time_scale * rng.uniform(0.7, 1.3))
    return len(files)


def backup_copy(work, p, rng, time_scale=1.0, files=None):
    src = tempfile.mkdtemp(prefix="ps_backup_src_")        # outside the watched area
    try:
        sources = make_victim_files(src, p["files"], rng, size_kb=p["size_kb"], n_folders=3)
        dst = os.path.join(work, "backup")
        os.makedirs(dst, exist_ok=True)
        nxt = time.time()
        for path in sources:
            retry_io(shutil.copy2, path, os.path.join(dst, os.path.basename(path)))
            nxt = _pace(nxt, p["fps"])
    finally:
        shutil.rmtree(src, ignore_errors=True)
    return len(sources)


def zip_extract(work, p, rng, time_scale=1.0, files=None):
    tmp = tempfile.mkdtemp(prefix="ps_zip_")
    try:
        archive = os.path.join(tmp, "download.zip")
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            for i in range(p["files"]):
                text = rng.random() < 0.5
                ext = rng.choice(TEXT_EXT if text else BIN_EXT)
                size = log_uniform_kb(*p["size_kb"], rng) * 1024
                z.writestr(f"pack/{rng.choice(WORDS)}_{i:04d}{ext}",
                           text_content(size, rng) if text else random_content(size, rng))
        out = os.path.join(work, "extracted")
        with zipfile.ZipFile(archive) as z:
            z.extractall(out)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return p["files"]


def updater_like(work, p, rng, time_scale=1.0, files=None):
    nxt = time.time()
    for path in files:
        retry_io(_write_bytes, path, semi_binary_content(os.path.getsize(path) or 4096, rng))
        nxt = _pace(nxt, p["fps"])
    return len(files)


def tmp_rename_saves(work, p, rng, time_scale=1.0, files=None):
    """Write name.tmp, then rename it to the real name (many editors and browsers do this)."""
    for i in range(int(p["files"])):
        ext = rng.choice([".docx", ".txt", ".xlsx", ".csv"])
        final = os.path.join(work, f"{rng.choice(WORDS)}_{i:03d}{ext}")
        tmp = final + ".tmp"
        retry_io(_write_bytes, tmp, text_content(log_uniform_kb(*p["size_kb"], rng) * 1024, rng))
        retry_io(os.rename, tmp, final)
        time.sleep(p["gap"] * time_scale * rng.uniform(0.7, 1.3))
    return int(p["files"])


def build_output(work, p, rng, time_scale=1.0, files=None):
    """A build tool: writes many small .tmp files, renames them to .obj, and rewrites some existing outputs."""
    folder = os.path.join(work, "build")
    os.makedirs(folder, exist_ok=True)
    nxt = time.time()
    for i in range(int(p["files"])):
        tmp = os.path.join(folder, f"unit_{i:04d}.tmp")
        retry_io(_write_bytes, tmp, semi_binary_content(log_uniform_kb(*p["size_kb"], rng) * 1024, rng))
        retry_io(os.rename, tmp, tmp[:-4] + ".obj")
        if files and i % 5 == 0:
            retry_io(_write_bytes, files[i % len(files)], semi_binary_content(8192, rng))
        nxt = _pace(nxt, p["fps"])
    return int(p["files"])


WORKLOADS = {"office_editing": office_editing, "backup_copy": backup_copy, "zip_extract": zip_extract,
             "updater_like": updater_like, "tmp_rename_saves": tmp_rename_saves, "build_output": build_output}
