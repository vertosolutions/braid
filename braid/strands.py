"""The public-key strands. Each is a KEM: encap(pk) -> (ct, ss), decap(sk, ct) -> ss.

The secret-shared strand is not a KEM over public keys; it lives in relay.py.
"""
from __future__ import annotations

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, mlkem
from pqcrypto.kem import hqc_256

from .errors import AuthenticationError

STRAND_CLASSICAL = 1
STRAND_LATTICE = 2
STRAND_CODE = 3
STRAND_RELAY = 4

STRAND_NAMES = {
    STRAND_CLASSICAL: "classical-p384",
    STRAND_LATTICE: "lattice-mlkem1024",
    STRAND_CODE: "code-hqc256",
    STRAND_RELAY: "relay-shamir",
}
STRAND_IDS = {v: k for k, v in STRAND_NAMES.items()}


class ClassicalP384:
    """ECDH on P-384 used as a KEM (ephemeral-static, DHKEM-style)."""
    id = STRAND_CLASSICAL
    _curve = ec.SECP384R1()

    def generate(self) -> tuple[bytes, bytes]:
        sk = ec.generate_private_key(self._curve)
        pk = sk.public_key().public_bytes(serialization.Encoding.X962,
                                          serialization.PublicFormat.UncompressedPoint)
        skb = sk.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                               serialization.NoEncryption())
        return pk, skb

    def _load_pub(self, pk: bytes) -> ec.EllipticCurvePublicKey:
        try:  # validates the point is on the curve
            return ec.EllipticCurvePublicKey.from_encoded_point(self._curve, pk)
        except (ValueError, TypeError):
            raise AuthenticationError() from None

    def encap(self, pk: bytes) -> tuple[bytes, bytes]:
        peer = self._load_pub(pk)
        eph = ec.generate_private_key(self._curve)
        ss = eph.exchange(ec.ECDH(), peer)
        ct = eph.public_key().public_bytes(serialization.Encoding.X962,
                                           serialization.PublicFormat.UncompressedPoint)
        return ct, ss

    def decap(self, skb: bytes, ct: bytes) -> bytes:
        sk = serialization.load_der_private_key(skb, None)
        return sk.exchange(ec.ECDH(), self._load_pub(ct))


class LatticeMLKEM1024:
    """ML-KEM-1024 (FIPS 203) via pyca/cryptography (OpenSSL / AWS-LC backend)."""
    id = STRAND_LATTICE

    def generate(self) -> tuple[bytes, bytes]:
        sk = mlkem.MLKEM1024PrivateKey.generate()
        return sk.public_key().public_bytes_raw(), sk.private_bytes_raw()

    def encap(self, pk: bytes) -> tuple[bytes, bytes]:
        try:
            ss, ct = mlkem.MLKEM1024PublicKey.from_public_bytes(pk).encapsulate()
        except ValueError:
            raise AuthenticationError() from None
        return ct, ss

    def decap(self, skb: bytes, ct: bytes) -> bytes:
        try:
            return mlkem.MLKEM1024PrivateKey.from_seed_bytes(skb).decapsulate(ct)
        except ValueError:
            raise AuthenticationError() from None


class CodeHQC256:
    """HQC-256 (NIST-selected code-based backup KEM) via the pqcrypto bindings."""
    id = STRAND_CODE

    def generate(self) -> tuple[bytes, bytes]:
        return hqc_256.keygen()

    def encap(self, pk: bytes) -> tuple[bytes, bytes]:
        if len(pk) != hqc_256.PUBLIC_KEY_SIZE:
            raise AuthenticationError()
        return hqc_256.encaps(pk)

    def decap(self, skb: bytes, ct: bytes) -> bytes:
        if len(ct) != hqc_256.CIPHERTEXT_SIZE:
            raise AuthenticationError()
        try:
            return hqc_256.decaps(skb, ct)
        except Exception:  # noqa: BLE001
            raise AuthenticationError() from None


KEMS = {
    STRAND_CLASSICAL: ClassicalP384(),
    STRAND_LATTICE: LatticeMLKEM1024(),
    STRAND_CODE: CodeHQC256(),
}
