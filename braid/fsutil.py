"""Safe file handling for secrets and plaintext.

- Keystore folders are created owner-only (0700) and files owner-only (0600),
  so on shared Unix machines other users cannot copy your encrypted identity for
  offline guessing or read the local API token. (Windows profile folders are
  already per-user.)
- Temporary files get unpredictable names and are created exclusively (O_EXCL),
  so a pre-planted file or symlink cannot capture plaintext.
- Writes are atomic: a crash leaves the old file or the new one, never half of each.
"""
from __future__ import annotations

import os
import tempfile

PRIVATE_FILE = 0o600
PRIVATE_DIR = 0o700


def private_dir(path: str) -> None:
    """Create `path` (and parents) owner-only if missing; tighten it if it exists."""
    os.makedirs(path, mode=PRIVATE_DIR, exist_ok=True)
    try:
        os.chmod(path, PRIVATE_DIR)
    except OSError:
        pass


def open_temp(final_path: str):
    """An exclusive, owner-only temporary file next to `final_path`.
    Returns (file object, temp path). Rename with os.replace when complete."""
    d = os.path.dirname(os.path.abspath(final_path))
    fd, tmp = tempfile.mkstemp(prefix=".braid-", suffix=".part", dir=d)
    try:
        os.chmod(tmp, PRIVATE_FILE)
    except OSError:
        pass
    return os.fdopen(fd, "wb"), tmp


def discard(tmp: str) -> None:
    try:
        os.remove(tmp)
    except OSError:
        pass


def write_private(path: str, data: bytes) -> None:
    """Atomically replace `path` with `data`, owner-only."""
    f, tmp = open_temp(path)
    try:
        with f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        discard(tmp)
        raise


def create_private(path: str, data: bytes) -> bool:
    """Create `path` only if it does not exist yet (race-free). Returns False if
    another process created it first."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
                     PRIVATE_FILE)
    except FileExistsError:
        return False
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return True
