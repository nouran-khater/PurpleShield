"""Helpers that create realistic victim files and 'encrypt' them reversibly with a KNOWN key (safe by design)."""
import hashlib
import os
import time

KEY = b"PurpleShield-demo-key"            # known key: every 'encryption' can be undone
WORDS = ("report budget client invoice meeting project summary contract policy draft review plan notes "
         "quarterly revenue schedule customer order delivery payment account balance forecast").split()
TEXT_EXT = [".txt", ".csv", ".log", ".md", ".json", ".xml", ".ini", ".py"]
BIN_EXT = [".docx", ".xlsx", ".pdf", ".jpg", ".png", ".pptx", ".zip"]
DECOY_NAMES = ["!000_Passwords.txt", "!000_Budget.csv", "!000_Contract.txt", "!000_Clients.txt"]


RETRY_STATS = {"retries": 0}      # how many times a file operation was blocked by another program and retried


def retry_io(fn, *args, tries=8, delay=0.05, **kwargs):
    """Runs fn; if Windows says the file is in use (PermissionError), waits a little and tries again."""
    for i in range(tries):
        try:
            return fn(*args, **kwargs)
        except PermissionError:
            if i == tries - 1:
                raise
            RETRY_STATS["retries"] += 1
            time.sleep(delay * (i + 1))


def keystream(n):
    out, counter = bytearray(), 0
    while len(out) < n:
        out += hashlib.sha256(KEY + counter.to_bytes(8, "little")).digest()
        counter += 1
    return bytes(out[:n])


def xor_crypt(data: bytes) -> bytes:
    """Encrypts AND decrypts (XOR with a deterministic key stream)."""
    if not data:
        return data
    n = len(data)
    return (int.from_bytes(data, "little") ^ int.from_bytes(keystream(n), "little")).to_bytes(n, "little")


def text_content(size, rng):
    para = " ".join(rng.choice(WORDS) for _ in range(300)) + "\n"
    return (para * (size // len(para) + 1))[:size].encode("utf-8")


def random_content(size, rng):
    return rng.randbytes(size)


def semi_binary_content(size, rng, random_fraction=0.7):
    """Like a program file: part random, part zeros (entropy well below encrypted data)."""
    data = bytearray(size)
    chunk = 64
    for i in range(0, size, chunk):
        if rng.random() < random_fraction:
            data[i:i + chunk] = rng.randbytes(min(chunk, size - i))
    return bytes(data)


def log_uniform_kb(lo, hi, rng):
    import math
    return max(1, int(math.exp(rng.uniform(math.log(max(1, lo)), math.log(max(2, hi))))))


def make_victim_files(root, n, rng, size_kb=(2, 200), n_folders=None, text_share=0.6):
    """Creates n files spread over a few sub-folders. Returns the list of paths."""
    n_folders = n_folders or rng.randint(2, 5)
    folders = [root] + [os.path.join(root, f"folder_{i}") for i in range(1, n_folders)]
    for f in folders:
        os.makedirs(f, exist_ok=True)
    paths = []
    for i in range(n):
        text = rng.random() < text_share
        ext = rng.choice(TEXT_EXT if text else BIN_EXT)
        size = log_uniform_kb(size_kb[0], size_kb[1], rng) * 1024
        data = text_content(size, rng) if text else random_content(size, rng)
        path = os.path.join(rng.choice(folders), f"{rng.choice(WORDS)}_{i:04d}{ext}")
        with open(path, "wb") as fh:
            fh.write(data)
        paths.append(path)
    return paths


def make_decoys(root, rng):
    paths = []
    for name in DECOY_NAMES:
        path = os.path.join(root, name)
        with open(path, "wb") as fh:
            fh.write(text_content(2048, rng))
        paths.append(path)
    return paths
