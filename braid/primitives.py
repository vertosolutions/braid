"""Thin wrappers around reviewed primitives. No new cryptography lives here.

- KDF: HKDF-SHA-512 (RFC 5869)
- MAC: HMAC-SHA-256
- AEAD: AES-256-GCM-SIV (RFC 8452); cascade tier adds ChaCha20-Poly1305 (RFC 8439)
"""
from __future__ import annotations

import hashlib
import hmac
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from .encoding import lp
from .errors import AuthenticationError, FormatError

CIPHER_AES = 1       # AES-256-GCM-SIV
CIPHER_CASCADE = 2   # AES-256-GCM-SIV inside ChaCha20-Poly1305, independent keys, two tags
CIPHER_NAMES = {CIPHER_AES: "aes256-gcm-siv", CIPHER_CASCADE: "aes256-gcm-siv+chacha20-poly1305"}
TAG_OVERHEAD = {CIPHER_AES: 16, CIPHER_CASCADE: 32}
NONCE_LEN = 12


def random_bytes(n: int) -> bytes:
    return os.urandom(n)


def sha512(*parts: bytes) -> bytes:
    return hashlib.sha512(lp(*parts)).digest()


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt or b"\x00" * 64, ikm, hashlib.sha512).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDFExpand(hashes.SHA512(), length, info).derive(prk)


def hmac256(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def ct_eq(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)


def key_len(cipher: int) -> int:
    if cipher == CIPHER_AES:
        return 32
    if cipher == CIPHER_CASCADE:
        return 64
    raise FormatError("unknown cipher")


def aead_encrypt(cipher: int, key: bytes, nonce: bytes, pt: bytes, aad: bytes) -> bytes:
    if len(key) != key_len(cipher) or len(nonce) != NONCE_LEN:
        raise ValueError("bad key or nonce length")
    inner = AESGCMSIV(key[:32]).encrypt(nonce, pt, aad)
    if cipher == CIPHER_AES:
        return inner
    return ChaCha20Poly1305(key[32:64]).encrypt(nonce, inner, aad)


def aead_decrypt(cipher: int, key: bytes, nonce: bytes, ct: bytes, aad: bytes) -> bytes:
    if len(key) != key_len(cipher) or len(nonce) != NONCE_LEN:
        raise ValueError("bad key or nonce length")
    try:
        if cipher == CIPHER_CASCADE:
            ct = ChaCha20Poly1305(key[32:64]).decrypt(nonce, ct, aad)
        return AESGCMSIV(key[:32]).decrypt(nonce, ct, aad)
    except InvalidTag:
        raise AuthenticationError() from None
    except ValueError:
        raise AuthenticationError() from None


def seal_simple(key32: bytes, pt: bytes, aad: bytes) -> bytes:
    """Random-nonce AES-256-GCM-SIV for small control messages (relay envelopes, shares)."""
    nonce = random_bytes(NONCE_LEN)
    return nonce + AESGCMSIV(key32).encrypt(nonce, pt, aad)


def open_simple(key32: bytes, blob: bytes, aad: bytes) -> bytes:
    if len(blob) < NONCE_LEN + 16:
        raise AuthenticationError()
    try:
        return AESGCMSIV(key32).decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], aad)
    except (InvalidTag, ValueError):
        raise AuthenticationError() from None
