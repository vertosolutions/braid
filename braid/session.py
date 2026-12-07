"""Forward-secret sessions: a symmetric KDF-chain ratchet seeded by a braided secret.

- Each message key is derived from a chain key, which is then replaced by its
  one-way successor. Holding today's state does not reveal yesterday's keys.
- rebraid(fresh) mixes in a new braided secret (e.g. from a fresh Braid key
  agreement), so a past state compromise heals once both sides rebraid.

Caveat: CPython cannot reliably wipe memory; "erasure" here means dropping
references. A production build would hold keys in locked, zeroised buffers.
"""
from __future__ import annotations

import struct

from .encoding import lp
from .errors import AuthenticationError, FormatError
from .primitives import aead_decrypt, aead_encrypt, CIPHER_AES, hkdf_expand, hkdf_extract

MAX_SKIP = 1000


class Session:
    def __init__(self, root: bytes, initiator: bool):
        if len(root) < 32:
            raise ValueError("root secret must be at least 32 bytes")
        self._initiator = initiator
        self._epoch = 0
        self._set_root(root)

    def _set_root(self, root: bytes) -> None:
        prk = hkdf_extract(b"braid-v1 session", root)
        a = hkdf_expand(prk, b"chain initiator->responder")
        b = hkdf_expand(prk, b"chain responder->initiator")
        self._root = hkdf_expand(prk, b"root")
        self._send, self._recv = (a, b) if self._initiator else (b, a)
        self._send_n = 0
        self._recv_n = 0
        self._skipped: dict[int, bytes] = {}

    @staticmethod
    def _step(chain: bytes) -> tuple[bytes, bytes]:
        prk = hkdf_extract(b"braid-v1 ratchet", chain)
        return hkdf_expand(prk, b"message"), hkdf_expand(prk, b"chain")

    def rebraid(self, fresh_secret: bytes) -> None:
        self._epoch += 1
        self._set_root(hkdf_expand(hkdf_extract(self._root, lp(fresh_secret)), b"rebraid", 32))

    def encrypt(self, pt: bytes, aad: bytes = b"") -> bytes:
        mk, self._send = self._step(self._send)
        hdr = struct.pack(">IQ", self._epoch, self._send_n)
        self._send_n += 1
        return hdr + aead_encrypt(CIPHER_AES, mk, b"\x00" * 12, pt, lp(hdr, aad))

    def decrypt(self, msg: bytes, aad: bytes = b"") -> bytes:
        if len(msg) < 12 + 16:
            raise FormatError("short message")
        hdr = msg[:12]
        epoch, n = struct.unpack(">IQ", hdr)
        if epoch != self._epoch:
            raise AuthenticationError("wrong epoch")
        if n < self._recv_n:
            mk = self._skipped.get(n)
            if mk is None:
                raise AuthenticationError("replayed or expired message")
            pt = aead_decrypt(CIPHER_AES, mk, b"\x00" * 12, msg[12:], lp(hdr, aad))
            del self._skipped[n]  # one use only, and only once it authenticates
            return pt
        else:
            if n - self._recv_n > MAX_SKIP:
                raise AuthenticationError("too many skipped messages")
            chain, skipped = self._recv, {}
            for i in range(self._recv_n, n):
                skipped[i], chain = self._step(chain)
            mk, chain = self._step(chain)
            pt = aead_decrypt(CIPHER_AES, mk, b"\x00" * 12, msg[12:], lp(hdr, aad))
            # Commit state only after the message authenticates.
            self._recv, self._recv_n = chain, n + 1
            self._skipped.update(skipped)
            return pt
