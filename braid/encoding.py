"""Unambiguous binary and canonical-JSON encodings.

Every variable-length field is length-prefixed, so no two different field
sequences can serialise to the same bytes (no concatenation ambiguity).
"""
from __future__ import annotations

import base64
import json
import struct

from .errors import FormatError

MAX_FIELD = 64 * 1024 * 1024  # hard cap on any single length-prefixed field


class Writer:
    def __init__(self) -> None:
        self._parts: list[bytes] = []

    def u8(self, v: int) -> "Writer":
        self._parts.append(struct.pack(">B", v))
        return self

    def u32(self, v: int) -> "Writer":
        self._parts.append(struct.pack(">I", v))
        return self

    def u64(self, v: int) -> "Writer":
        self._parts.append(struct.pack(">Q", v))
        return self

    def blob(self, b: bytes) -> "Writer":
        b = bytes(b)
        if len(b) > MAX_FIELD:
            raise FormatError("field too large")
        self.u32(len(b))
        self._parts.append(b)
        return self

    def raw(self, b: bytes) -> "Writer":
        self._parts.append(bytes(b))
        return self

    def getvalue(self) -> bytes:
        return b"".join(self._parts)


class Reader:
    def __init__(self, data: bytes) -> None:
        self._d = memoryview(bytes(data))
        self._p = 0

    def _take(self, n: int) -> bytes:
        if n < 0 or self._p + n > len(self._d):
            raise FormatError("truncated input")
        out = bytes(self._d[self._p:self._p + n])
        self._p += n
        return out

    def u8(self) -> int:
        return self._take(1)[0]

    def u32(self) -> int:
        return struct.unpack(">I", self._take(4))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self._take(8))[0]

    def blob(self, max_len: int = MAX_FIELD) -> bytes:
        n = self.u32()
        if n > max_len:
            raise FormatError("field exceeds limit")
        return self._take(n)

    def text(self, max_len: int = 256) -> str:
        try:
            return self.blob(max_len).decode("utf-8", "strict")
        except UnicodeDecodeError:
            raise FormatError("invalid UTF-8") from None

    def raw(self, n: int) -> bytes:
        return self._take(n)

    def remaining(self) -> int:
        return len(self._d) - self._p

    def expect_end(self) -> None:
        if self.remaining():
            raise FormatError("trailing bytes")


def lp(*parts: bytes) -> bytes:
    """Length-prefixed concatenation, used for hashing/KDF inputs."""
    w = Writer()
    for p in parts:
        w.blob(p)
    return w.getvalue()


MAX_JSON_INT_DIGITS = 640      # Python < 3.11 parses huge integers in quadratic time
MAX_JSON_DEPTH = 64


def _bounded_int(s: str) -> int:
    if len(s) > MAX_JSON_INT_DIGITS:
        raise FormatError("number too long")
    return int(s)


def _no_constants(name: str):
    raise FormatError(f"{name} is not valid JSON")


def _depth_ok(raw: bytes | str) -> bool:
    """Cheap pre-scan so deeply nested input fails fast instead of recursing."""
    depth = 0
    in_str = esc = False
    for ch in (raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else raw):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                return False
        elif ch in "]}":
            depth -= 1
    return True


def safe_json_loads(raw: bytes | str):
    """json.loads for attacker-controlled input: bounded integers, bounded
    nesting, no NaN/Infinity. Every failure is a FormatError."""
    try:
        if not _depth_ok(raw):
            raise FormatError("JSON nested too deeply")
        return json.loads(raw, parse_int=_bounded_int, parse_constant=_no_constants)
    except FormatError:
        raise
    except (ValueError, RecursionError, TypeError) as e:
        raise FormatError("invalid JSON") from e


def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def b64d(s: str) -> bytes:
    try:
        return base64.b64decode(s.encode("ascii"), validate=True)
    except Exception as e:  # noqa: BLE001
        raise FormatError("bad base64") from e
