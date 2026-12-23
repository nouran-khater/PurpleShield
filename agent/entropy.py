"""Shannon entropy (bits per byte, 0..8). Encrypted data is close to 8, plain text is around 4-5."""
import math
import os
import sys
from collections import Counter


def shannon_entropy(data: bytes) -> float:
    n = len(data)
    if n == 0:
        return 0.0
    h = -sum((c / n) * math.log2(c / n) for c in Counter(data).values())
    return h if h > 0 else 0.0


def _open_shared_windows(path):
    """Opens a file for reading WITHOUT blocking other programs.

    Python's normal open() on Windows does not allow others to rename or delete the file while it is open
    (WinError 32). A monitor must never get in the way, so we ask Windows for FILE_SHARE_DELETE as well."""
    import ctypes
    import msvcrt
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
    k32.CreateFileW.restype = ctypes.c_void_p
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    GENERIC_READ, SHARE_READ_WRITE_DELETE, OPEN_EXISTING, ATTRIBUTE_NORMAL = 0x80000000, 0x7, 3, 0x80
    handle = k32.CreateFileW(path, GENERIC_READ, SHARE_READ_WRITE_DELETE, None, OPEN_EXISTING, ATTRIBUTE_NORMAL, None)
    if handle is None or handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY)
    except Exception:
        k32.CloseHandle(handle)
        raise
    return os.fdopen(fd, "rb")


def _open_shared(path):
    if sys.platform == "win32":
        try:
            return _open_shared_windows(path)
        except OSError:
            raise                                   # missing or exclusively locked file: the caller returns None
        except Exception:
            pass                                    # unexpected ctypes problem: fall back to the normal open()
    return open(path, "rb")


def file_entropy(path, sample_bytes=16384):
    """Entropy of the FIRST sample_bytes of a file (big files are slow). None if unreadable or empty."""
    try:
        with _open_shared(path) as f:
            data = f.read(sample_bytes)
    except OSError:
        return None
    if not data:
        return None
    return round(shannon_entropy(data), 4)
