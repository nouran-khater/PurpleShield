import os

import time

from pathlib import Path



TEST_AREA = Path(r"C:\PurpleShield\test_area")





def run_normal_activity() -> None:

    if not TEST_AREA.exists():

        raise FileNotFoundError(f"Target folder not found: {TEST_AREA}")



    temp_file = TEST_AREA / "daily_draft.txt"

    renamed_file = TEST_AREA / "daily_note_final.txt"



    print("[*] Creating normal file...")

    temp_file.write_text("Daily work note - normal activity test.\n", encoding="utf-8")

    time.sleep(1.5)



    print("[*] Appending normal line...")

    with temp_file.open("a", encoding="utf-8") as f:

        f.write("Second normal line added calmly.\n")

    time.sleep(1.5)



    print("[*] Renaming normal file...")

    if renamed_file.exists():

        renamed_file.unlink()

    temp_file.rename(renamed_file)

    time.sleep(1.5)



    print("[*] Cleaning up temporary normal file...")

    renamed_file.unlink()

    time.sleep(1.0)



    print("[+] Normal activity completed successfully.")





if __name__ == "__main__":
    run_normal_activity()