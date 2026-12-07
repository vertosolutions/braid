"""Device-bound secret.

The concept calls for a key locked in the device's security chip. This
prototype uses Windows DPAPI (CryptProtectData), which binds the secret to the
current Windows user account; on machines with credential-guard / TPM-backed
DPAPI that is hardware-assisted, otherwise it is OS-protected only. A
production build should use the TPM (Windows CNG / Platform Crypto Provider),
Secure Enclave (macOS) or a PKCS#11 token.
"""
from __future__ import annotations

import os
import sys

from .errors import BraidError
from .fsutil import create_private, private_dir
from .primitives import random_bytes


def _dpapi(data: bytes, protect: bool) -> bytes:
    if sys.platform != "win32":
        raise BraidError("device binding is only implemented on Windows (DPAPI) in this prototype")
    import ctypes
    from ctypes import wintypes

    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    buf = ctypes.create_string_buffer(data, len(data))
    inp = BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out = BLOB()
    entropy_bytes = b"braid-v1 device"
    ebuf = ctypes.create_string_buffer(entropy_bytes, len(entropy_bytes))
    ent = BLOB(len(entropy_bytes), ctypes.cast(ebuf, ctypes.POINTER(ctypes.c_char)))
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    CRYPTPROTECT_UI_FORBIDDEN = 0x1
    ok = fn(ctypes.byref(inp), None, ctypes.byref(ent), None, None, CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out))
    if not ok:
        raise BraidError("DPAPI call failed (wrong user or machine?)")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(out.pbData)


def default_path() -> str:
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(base, "braid", "device.key")


def get_or_create(path: str | None = None) -> bytes:
    path = path or default_path()
    if not os.path.exists(path):
        secret = random_bytes(32)
        private_dir(os.path.dirname(path))
        # Exclusive create: if two processes race, both end up with the winner's
        # secret instead of one silently locking files with a key that is then lost.
        if create_private(path, _dpapi(secret, protect=True)):
            return secret
    with open(path, "rb") as f:
        return _dpapi(f.read(), protect=False)
