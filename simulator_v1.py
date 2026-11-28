import base64
import hashlib
import json
import sys
import time
from pathlib import Path

TEST_AREA = Path(r"C:\PurpleShield\test_area")
BACKUP_DIR = Path(r"C:\PurpleShield\tests\backup_restore")
MANIFEST_FILE = BACKUP_DIR / "manifest.json"
DEMO_KEY = "PurpleShield-Phase2-SafeSim-Key"


def derive_stream(key: str, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        digest = hashlib.sha256(f"{key}:{counter}".encode("utf-8")).digest()
        out.extend(digest)
        counter += 1
    return bytes(out[:length])


def xor_bytes(data: bytes, key: str) -> bytes:
    stream = derive_stream(key, len(data))
    return bytes(b ^ s for b, s in zip(data, stream))


def simulate_encryption() -> None:
    if not TEST_AREA.exists():
        raise FileNotFoundError(f"Target folder not found: {TEST_AREA}")

    files = [f for f in TEST_AREA.iterdir() if f.is_file()]
    if not files:
        print("[!] No files found in test_area to simulate.")
        return

    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    manifest = {}

    print(f"[*] Starting safe simulation on {len(files)} file(s) in {TEST_AREA}...")
    for idx, file_path in enumerate(files, start=1):
        original_bytes = file_path.read_bytes()
        backup_name = f"orig_{idx}_{file_path.name}.b64"
        (BACKUP_DIR / backup_name).write_text(
            base64.b64encode(original_bytes).decode("ascii"), encoding="utf-8"
        )

        transformed = xor_bytes(original_bytes + b"\n[SIMULATED_BLOCK]", DEMO_KEY)
        sim_name = file_path.with_name(f"{file_path.name}.locked_sim")

        print(f"  -> [{idx}/{len(files)}] Modifying & renaming: {file_path.name} -> {sim_name.name}")
        file_path.write_bytes(transformed)
        time.sleep(0.4)
        file_path.rename(sim_name)

        manifest[str(sim_name)] = {
            "original_path": str(file_path),
            "backup_file": backup_name,
        }
        time.sleep(0.8)

    MANIFEST_FILE.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print("[+] Simulation finished safely inside test_area.")
    print(f"[i] To restore original files, run: python {Path(__file__).name} --restore")


def restore_files() -> None:
    if not MANIFEST_FILE.exists():
        print("[!] No backup manifest found. Nothing to restore.")
        return

    manifest = json.loads(MANIFEST_FILE.read_text(encoding="utf-8"))
    print(f"[*] Restoring {len(manifest)} file(s)...")

    for sim_path_str, info in manifest.items():
        sim_path = Path(sim_path_str)
        orig_path = Path(info["original_path"])
        backup_path = BACKUP_DIR / info["backup_file"]

        if backup_path.exists():
            orig_bytes = base64.b64decode(backup_path.read_text(encoding="utf-8"))
            if sim_path.exists():
                sim_path.rename(orig_path)
            orig_path.write_bytes(orig_bytes)
            print(f"  -> Restored: {orig_path.name}")
            time.sleep(0.5)

    print("[+] Restore completed.")


if __name__ == "__main__":
    if "--restore" in sys.argv:
        restore_files()
    else:
        simulate_encryption()