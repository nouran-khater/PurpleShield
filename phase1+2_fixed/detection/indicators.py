"""Two separate families of indicators (the playbook insists on keeping them apart).

1) ENCRYPTION indicators (strong): shadow-copy deletion (here), entropy and mass rename/modify (features.py).
2) POSSIBLE data-theft indicators (weak): reading or compressing files does NOT prove theft.
   The agent cannot even SEE file reads (the OS does not report them), so the only visible trace is a big
   archive appearing. Such alerts are always worded 'possible'.

LIMITATION: process events come from polling every second, so a very short-lived 'vssadmin' can be missed.
NEVER run the real command in tests: use a harmless process whose command line contains the text.
"""
import re

SHADOW_PATTERNS = [
    re.compile(r"vssadmin(\.exe)?\W.*delete\s+shadows"),
    re.compile(r"vssadmin(\.exe)?\W.*resize\s+shadowstorage"),
    re.compile(r"wmic.*shadowcopy.*delete"),
    re.compile(r"bcdedit.*recoveryenabled\s+no"),
    re.compile(r"wbadmin.*delete\s+(catalog|systemstatebackup)"),
]
ARCHIVE_EXT = {".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".xz"}


def shadow_copy_indicator(events) -> bool:
    for e in events:
        proc = e.get("process") or {}
        cmd = " ".join(str(x) for x in (proc.get("cmdline") or [])).lower()
        if cmd and any(p.search(cmd) for p in SHADOW_PATTERNS):
            return True
    return False


def _ext(path):
    name = path.replace("\\", "/").rsplit("/", 1)[-1]
    i = name.rfind(".")
    return name[i:].lower() if i > 0 else ""


def staging_archives(events, min_bytes):
    """Unique big archives that appeared (created or renamed into place): [(path, size)]."""
    seen = {}
    for e in events:
        if e.get("event_type") != "file" or e.get("action") not in ("created", "moved", "modified"):
            continue
        p = e.get("path") or ""
        if _ext(p) in ARCHIVE_EXT and (e.get("size") or 0) >= min_bytes:
            seen[p] = e.get("size")
    return sorted(seen.items())


def data_theft_indicators(events, min_bytes=1_000_000):
    return [f"possible_data_staging: archive {p.replace(chr(92), '/').rsplit('/', 1)[-1]} ({s} bytes). "
            "Reading or compressing files is not proof of theft" for p, s in staging_archives(events, min_bytes)]
