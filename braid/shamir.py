"""Shamir secret sharing over GF(2^8), byte by byte.

Any k shares reconstruct the secret. Any k-1 shares are statistically
independent of it (information-theoretic, no hardness assumption).

Note: this pure-Python field arithmetic uses table lookups and is not
constant-time. Fine for a prototype; a production build would use a
constant-time implementation.
"""
from __future__ import annotations

import secrets

from .errors import FormatError

_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x2 = (_x << 1) ^ (0x11B if _x & 0x80 else 0)
    _x = _x2 ^ _x  # multiply by generator 0x03
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError
    if a == 0:
        return 0
    return _EXP[(_LOG[a] - _LOG[b]) % 255]


def split(secret: bytes, k: int, n: int) -> list[tuple[int, bytes]]:
    if not (2 <= k <= n <= 255):
        raise ValueError("need 2 <= k <= n <= 255")
    rand = secrets.token_bytes(len(secret) * (k - 1))
    shares = []
    for x in range(1, n + 1):
        out = bytearray(len(secret))
        for i, s in enumerate(secret):
            coeffs = rand[i * (k - 1):(i + 1) * (k - 1)]
            # Horner evaluation of s + c1 x + ... + c_{k-1} x^{k-1}
            y = 0
            for c in reversed(coeffs):
                y = _mul(y, x) ^ c
            y = _mul(y, x) ^ s
            out[i] = y
        shares.append((x, bytes(out)))
    return shares


def combine(shares: list[tuple[int, bytes]]) -> bytes:
    if len(shares) < 2:
        raise FormatError("need at least two shares")
    xs = [x for x, _ in shares]
    if len(set(xs)) != len(xs) or any(not (1 <= x <= 255) for x in xs):
        raise FormatError("bad share indices")
    length = len(shares[0][1])
    if any(len(y) != length for _, y in shares):
        raise FormatError("share length mismatch")
    secret = bytearray(length)
    for i, (xi, yi) in enumerate(shares):
        num, den = 1, 1
        for j, (xj, _) in enumerate(shares):
            if i != j:
                num = _mul(num, xj)
                den = _mul(den, xj ^ xi)
        li = _div(num, den)
        for b in range(length):
            secret[b] ^= _mul(yi[b], li)
    return bytes(secret)
