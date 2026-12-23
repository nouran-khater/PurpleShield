"""Scenario catalog: what we simulate and what the detector SHOULD do about each one.

Expected outcomes are written BEFORE running anything. Params with a (low, high) tuple are sampled
per run (so no two runs are identical); params with a list pick one value at random.

  kind     attack | benign | suspicious      runner  how simulator/run_scenario.py executes it
  expected_detect / expected_level   attack: alert at least this level; benign: stay below medium
  holdout  True = reserved for the FINAL test: never used for training, tuning or threshold choices

SAFETY: only inside the isolated VM, only inside test_area/sim_runs/, never real malware. The shadow-copy
scenario starts a HARMLESS process whose command line only contains the text; it never runs vssadmin.
"""

NEW_EXT = [".locked", ".enc", ".crypt", ".pshield"]
EXT_MODE = ["append", "replace"]

SCENARIOS = [
    # ---------------- attacks ----------------
    dict(id="fast_encrypt", kind="attack", runner="attack",
         description="Encrypt and rename 120-200 files in a few seconds, alphabetical order, decoys included.",
         params=dict(files=(120, 200), fps=(60.0, 140.0), order="alphabetical", new_ext=NEW_EXT, ext_mode=EXT_MODE,
                     rename=True, modify=True, decoys=True, size_kb=(2, 200)),
         touches_honeypot=True, expected_detect=True, expected_level="high", holdout=False,
         note="The classic. Caught by behaviour and by the honeypot."),
    dict(id="fast_encrypt_random_order", kind="attack", runner="attack",
         description="Same speed, random order (the first file touched is not a decoy).",
         params=dict(files=(120, 200), fps=(60.0, 140.0), order="random", new_ext=NEW_EXT, ext_mode=EXT_MODE,
                     rename=True, modify=True, decoys=True, size_kb=(2, 200)),
         touches_honeypot=True, expected_detect=True, expected_level="high", holdout=False,
         note="Tests the assumption that ransomware goes alphabetically (it is only an assumption)."),
    dict(id="slow_encrypt", kind="attack", runner="attack",
         description="One file every 2-4 s (about 1.5 minutes).",
         params=dict(files=(25, 35), gap=(2.0, 4.0), order="random", new_ext=NEW_EXT, ext_mode=EXT_MODE,
                     rename=True, modify=True, decoys=False, size_kb=(2, 200)),
         touches_honeypot=False, expected_detect=True, expected_level="medium", holdout=False,
         note="Hardest for 10 s windows: it needs the 60 s view. Late detection is acceptable, none is not."),
    dict(id="intermittent_encrypt", kind="attack", runner="attack",
         description="Bursts of 15-25 files, then 20-30 s of silence, three times.",
         params=dict(burst_files=(15, 25), bursts=3, pause=(20.0, 30.0), fps=(20.0, 50.0), order="random",
                     new_ext=NEW_EXT, ext_mode=EXT_MODE, rename=True, modify=True, decoys=False, size_kb=(2, 200)),
         touches_honeypot=False, expected_detect=True, expected_level="medium", holdout=False,
         note="Evades simple 'N files in T seconds' rules."),
    dict(id="skip_honeypots", kind="attack", runner="attack",
         description="Encrypts only regular files and never touches a decoy.",
         params=dict(files=(100, 160), fps=(20.0, 60.0), order="random", new_ext=NEW_EXT, ext_mode=EXT_MODE,
                     rename=True, modify=True, decoys=False, size_kb=(2, 200)),
         touches_honeypot=False, expected_detect=True, expected_level="high", holdout=False,
         note="Proves the detector does not depend on honeypots alone."),
    dict(id="encrypt_in_place_no_rename", kind="attack", runner="attack",
         description="Overwrites content with encrypted bytes and keeps name and extension.",
         params=dict(files=(80, 140), fps=(20.0, 60.0), order="random", rename=False, modify=True, decoys=False,
                     size_kb=(2, 200)),
         touches_honeypot=False, expected_detect=True, expected_level="medium", holdout=False,
         note="No extension change; only mass-modify and entropy can carry the detection (and entropy is "
              "blind for already-compressed formats such as .docx)."),
    dict(id="rename_only", kind="attack", runner="attack",
         description="Changes the extension of 60-100 files without touching their content.",
         params=dict(files=(60, 100), fps=(20.0, 60.0), order="random", new_ext=NEW_EXT, ext_mode=EXT_MODE,
                     rename=True, modify=False, decoys=False, size_kb=(2, 200)),
         touches_honeypot=False, expected_detect=True, expected_level="medium", holdout=False,
         note="Extension changes and renames, with no entropy."),
    dict(id="shadow_copy_then_encrypt", kind="attack", runner="attack",
         description="A harmless process whose command line says 'vssadmin delete shadows', then a short encryption.",
         params=dict(files=(30, 60), fps=(10.0, 30.0), order="random", new_ext=NEW_EXT, ext_mode=EXT_MODE,
                     rename=True, modify=True, decoys=False, fake_vssadmin=True, size_kb=(2, 200)),
         touches_honeypot=False, expected_detect=True, expected_level="high", holdout=False,
         note="Tests the shadow-copy indicator. NEVER run the real command. Our 1 s polling may miss a real one."),
    dict(id="multi_process_attack", kind="attack", runner="attack",
         description="A parent starts 3-5 child processes, each encrypting a share of the files.",
         params=dict(files=(120, 200), children=(3, 5), fps=(40.0, 100.0), order="random", new_ext=NEW_EXT,
                     ext_mode=EXT_MODE, rename=True, modify=True, decoys=True, size_kb=(2, 200)),
         touches_honeypot=True, expected_detect=True, expected_level="high", holdout=False,
         note="Also feeds the Process Tree work in Phase 5."),
    dict(id="attack_with_benign_noise", kind="attack", runner="attack",
         description="A fast encryption while normal editing happens at the same time.",
         params=dict(files=(100, 160), fps=(30.0, 80.0), order="random", new_ext=NEW_EXT, ext_mode=EXT_MODE,
                     rename=True, modify=True, decoys=True, noise=True, size_kb=(2, 200)),
         touches_honeypot=True, expected_detect=True, expected_level="high", holdout=False,
         note="Detection must survive noise."),
    dict(id="holdout_unusual_variant", kind="attack", runner="attack",
         description="Unusual extension, sizes from 1 KB to 3 MB, medium speed, largest files first, decoys untouched.",
         params=dict(files=(60, 100), fps=(8.0, 15.0), order="by_size", new_ext=[".xyz123"], ext_mode=["append"],
                     rename=True, modify=True, decoys=False, size_kb=(1, 3000)),
         touches_honeypot=False, expected_detect=True, expected_level="medium", holdout=True,
         note="FINAL TEST ONLY. Never tune on it."),

    # ---------------- benign ----------------
    dict(id="benign_office_editing", kind="benign", runner="benign:office_editing",
         description="A user edits and saves a few documents several times.",
         params=dict(files=(3, 6), saves=(2, 4), gap=(2.0, 5.0)),
         touches_honeypot=False, expected_detect=False, expected_level="low", holdout=False, note="Basic sanity."),
    dict(id="benign_backup_copy", kind="benign", runner="benign:backup_copy",
         description="Copies 150-300 files into a folder (a burst of 'created').",
         params=dict(files=(150, 300), fps=(60.0, 150.0), size_kb=(2, 200)),
         touches_honeypot=False, expected_detect=False, expected_level="low", holdout=False,
         note="Classic false positive: mass creation."),
    dict(id="benign_zip_extract", kind="benign", runner="benign:zip_extract",
         description="Extracts an archive with 100-250 files of mixed extensions.",
         params=dict(files=(100, 250), size_kb=(1, 100)),
         touches_honeypot=False, expected_detect=False, expected_level="low", holdout=False,
         note="Many new files with extension variety."),
    dict(id="benign_updater_like", kind="benign", runner="benign:updater_like",
         description="A trusted updater rewrites 50-100 existing binary files.",
         params=dict(files=(50, 100), fps=(20.0, 60.0), size_kb=(4, 200)),
         touches_honeypot=False, expected_detect=False, expected_level="low", holdout=False,
         note="Looks like mass-modify. Without the process identity only the content (not encrypted) tells them apart."),
    dict(id="benign_tmp_rename_saves", kind="benign", runner="benign:tmp_rename_saves",
         description="Saves through a temporary file that is renamed (what many editors and browsers do).",
         params=dict(files=(20, 40), gap=(0.5, 2.0), size_kb=(2, 100)),
         touches_honeypot=False, expected_detect=False, expected_level="low", holdout=False,
         note="Produces renames with extension changes: a classic source of false positives."),
    dict(id="holdout_benign_build_output", kind="benign", runner="benign:build_output",
         description="A build tool writes 100-180 small .tmp files and renames them to .obj, and rewrites some.",
         params=dict(files=(100, 180), fps=(25.0, 60.0), size_kb=(2, 40)),
         touches_honeypot=False, expected_detect=False, expected_level="low", holdout=True,
         note="FINAL TEST ONLY. A hard benign case: fast renames with extension changes."),

    # ---------------- suspicious, but not proven ----------------
    dict(id="possible_data_theft", kind="suspicious", runner="theft",
         description="Reads 100-160 files and creates one big archive. The agent cannot see reads, only the archive.",
         params=dict(files=(100, 160), size_kb=(20, 200)),
         touches_honeypot=False, expected_detect=True, expected_level="medium", holdout=False,
         note="The alert must say POSSIBLE data staging. Reading or compressing does not prove theft."),
]

BY_ID = {s["id"]: s for s in SCENARIOS}


KEEP_AS_RANGE = {"size_kb"}          # these stay (low, high) tuples: the runner draws a size per file


def sample_params(params, rng):
    """Turns ranges into numbers and lists into one choice."""
    out = {}
    for k, v in params.items():
        if k in KEEP_AS_RANGE:
            out[k] = v
        elif isinstance(v, tuple) and len(v) == 2:
            lo, hi = v
            out[k] = rng.randint(lo, hi) if isinstance(lo, int) and isinstance(hi, int) else rng.uniform(lo, hi)
        elif isinstance(v, list):
            out[k] = rng.choice(v)
        else:
            out[k] = v
    return out


def to_markdown():
    rows = ["| id | kind | decoys | expected | level | holdout |", "|---|---|---|---|---|---|"]
    for s in SCENARIOS:
        rows.append("| {id} | {kind} | {d} | {e} | {l} | {h} |".format(
            id=s["id"], kind=s["kind"], d="yes" if s["touches_honeypot"] else "no",
            e="alert" if s["expected_detect"] else "quiet", l=s["expected_level"], h="YES" if s["holdout"] else ""))
    return "\n".join(rows)


if __name__ == "__main__":
    print(to_markdown())
