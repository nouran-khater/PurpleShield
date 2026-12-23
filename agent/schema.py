"""Event Schema v1 validator.

Usage:  python -m agent.schema logs\\events.jsonl
Prints how many lines are valid and the first few problems.
"""
import json
import sys

FILE_ACTIONS = {"created", "modified", "deleted", "moved"}
PROC_ACTIONS = {"started"}


def _is_num(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def validate_event(e):
    """Returns a list of problems. Empty list = valid."""
    if not isinstance(e, dict):
        return ["event is not a JSON object"]
    errs = []
    if e.get("schema_version") != 1:
        errs.append("schema_version must be 1")
    for k in ("event_id", "event_type", "action"):
        if not isinstance(e.get(k), str) or not e.get(k):
            errs.append(f"{k} must be a non-empty string")
    if not _is_num(e.get("timestamp")):
        errs.append("timestamp must be a number (epoch seconds)")

    et = e.get("event_type")
    if et == "file":
        if e.get("action") not in FILE_ACTIONS:
            errs.append(f"file action must be one of {sorted(FILE_ACTIONS)}")
        for k in ("path", "filename", "extension"):
            if not isinstance(e.get(k), str):
                errs.append(f"{k} must be a string")
        size = e.get("size")
        if size is not None and (not isinstance(size, int) or isinstance(size, bool)):
            errs.append("size must be an integer or null")
        ent = e.get("entropy")
        if ent is not None and (not _is_num(ent) or not 0 <= ent <= 8):
            errs.append("entropy must be a number between 0 and 8, or null")
    elif et == "process":
        if e.get("action") not in PROC_ACTIONS:
            errs.append(f"process action must be one of {sorted(PROC_ACTIONS)}")
        if not isinstance(e.get("process"), dict):
            errs.append("process events must carry a process object")
    elif isinstance(et, str):
        errs.append("event_type must be 'file' or 'process'")

    proc = e.get("process")
    if proc is not None:
        if not isinstance(proc, dict):
            errs.append("process must be an object or null")
        else:
            if not isinstance(proc.get("pid"), int):
                errs.append("process.pid must be an integer")
            if "confidence" in proc:
                c = proc["confidence"]
                if not _is_num(c) or not 0 <= c <= 1:
                    errs.append("process.confidence must be a number between 0 and 1")
    return errs


def validate_file(path, show=5):
    ok = bad = 0
    shown = 0
    with open(path, "r", encoding="utf-8") as f:
        for n, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
                errs = validate_event(e)
            except json.JSONDecodeError:
                errs = ["line is not valid JSON"]
            if errs:
                bad += 1
                if shown < show:
                    print(f"  line {n}: {'; '.join(errs)}")
                    shown += 1
            else:
                ok += 1
    print(f"{path}: valid={ok} invalid={bad}")
    return ok, bad


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: python -m agent.schema <events.jsonl>")
        sys.exit(1)
    validate_file(sys.argv[1])
