import io
import os
import struct
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from braid import Identity, PolicyAuthority, Relay, RelayNetwork  # noqa: E402
from braid.container import _read_header  # noqa: E402

FAST_ARGON = (19 * 1024, 2, 1)  # the allowed floor, keeps tests quick


@pytest.fixture(scope="session")
def net():
    return RelayNetwork([Relay(f"relay-{c}", operator=f"operator-{c}") for c in "ABCDE"])


@pytest.fixture(scope="session")
def alice(net):
    return Identity.generate("alice", "maximum", network=net, threshold=3)


@pytest.fixture(scope="session")
def bob(net):
    return Identity.generate("bob", "maximum", network=net, threshold=3)


@pytest.fixture(scope="session")
def carol():
    return Identity.generate("carol", "high")


@pytest.fixture(scope="session")
def dave():
    return Identity.generate("dave", "standard")


@pytest.fixture(scope="session")
def mallory():
    return Identity.generate("mallory", "high")


@pytest.fixture(scope="session")
def authority():
    return PolicyAuthority.generate()


def split_object(blob: bytes):
    """Return byte ranges of every region of an object, for targeted tampering."""
    src = io.BytesIO(blob)
    core_bytes, core, keysec = _read_header(src)
    regions = {"magic": (0, 4)}
    p = 4
    regions["core"] = (p + 4, p + 4 + len(core_bytes))
    p += 4 + len(core_bytes)
    regions["keysec"] = (p + 4, p + 4 + len(keysec))
    p += 4 + len(keysec)
    records = []
    while True:
        final, n = struct.unpack(">BI", blob[p:p + 5])
        records.append((p, p + 5 + n))
        p += 5 + n
        if final:
            break
    regions["records"] = records
    regions["trailer"] = (p, len(blob))
    return regions
