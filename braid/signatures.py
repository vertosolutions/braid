"""Hybrid signatures in two modes.

normal: ECDSA P-384 + ML-DSA-87 + SLH-DSA-SHA2-256s (~35 KB, ~1 s to sign).
        SLH-DSA relies only on the hash function, so a normal signature
        survives a break of both elliptic curves and lattices.
fast:   ECDSA P-384 + ML-DSA-87 (~4.8 KB, a few ms). Still classical + post-
        quantum, but without the hash-based safety net.

The mode is part of what every component signs, so a normal signature cannot
be stripped down to a fast one, and a fast one cannot be relabelled. A
verifier requires every algorithm of the declared mode that the policy has not
revoked; fast mode is refused outright if the policy revokes either of its
algorithms or switches fast signatures off.
"""
from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from pqcrypto.sign import slh_dsa_sha2_256s as slh

from .encoding import Reader, Writer, b64d, b64e, canonical_json, lp
from .errors import FormatError, SignatureError
from .primitives import sha256

ALG_ECDSA = "ecdsa-p384"
ALG_MLDSA = "ml-dsa-87"
ALG_SLHDSA = "slh-dsa-sha2-256s"
ALL_ALGS = (ALG_ECDSA, ALG_MLDSA, ALG_SLHDSA)
# P-384 group order. ECDSA (r, s) and (r, n - s) are both valid; only the low-s
# form is produced and accepted, so a signature cannot be altered by anyone.
P384_N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973
PQ_ALGS = (ALG_MLDSA, ALG_SLHDSA)

MODE_NORMAL = "normal"
MODE_FAST = "fast"
MODE_ALGS = {MODE_NORMAL: ALL_ALGS, MODE_FAST: (ALG_ECDSA, ALG_MLDSA)}
_MODE_IDS = {MODE_NORMAL: 1, MODE_FAST: 2}
_MODE_BY_ID = {v: k for k, v in _MODE_IDS.items()}


def _tbs(context: bytes, mode: str, msg: bytes) -> bytes:
    return lp(b"braid-v1 signature", context, mode.encode("ascii"), msg)


def check_mode(mode: str) -> str:
    if mode not in MODE_ALGS:
        raise ValueError(f"signature mode must be one of {sorted(MODE_ALGS)}")
    return mode


def signature_mode(blob: bytes) -> str:
    """The mode a signature claims. Unauthenticated until verify() succeeds."""
    if not blob or blob[0] not in _MODE_BY_ID:
        raise SignatureError("unknown signature mode")
    return _MODE_BY_ID[blob[0]]


def required_for(mode: str, policy_required: list[str], fast_allowed: bool) -> list[str]:
    """Algorithms a signature of `mode` must carry under the current policy."""
    algs = MODE_ALGS[check_mode(mode)]
    if mode == MODE_FAST:
        if not fast_allowed or any(a not in policy_required for a in algs):
            raise SignatureError("policy does not allow fast signatures; use normal mode")
        return list(algs)
    need = [a for a in algs if a in policy_required]
    if not any(a in PQ_ALGS for a in need):
        raise SignatureError("policy leaves no post-quantum signature algorithm")
    return need


class HybridVerifyKey:
    def __init__(self, pubs: dict[str, bytes]):
        if set(pubs) != set(ALL_ALGS):
            raise FormatError("verify key must contain all algorithms")
        self.pubs = dict(pubs)

    def to_dict(self) -> dict:
        return {a: b64e(self.pubs[a]) for a in ALL_ALGS}

    @classmethod
    def from_dict(cls, d: dict) -> "HybridVerifyKey":
        return cls({a: b64d(d[a]) for a in ALL_ALGS})

    def fingerprint(self) -> bytes:
        return sha256(canonical_json(self.to_dict()))

    def _verify_one(self, alg: str, tbs: bytes, sig: bytes) -> bool:
        try:
            if alg == ALG_ECDSA:
                r_, s_ = decode_dss_signature(sig)
                if s_ > P384_N // 2 or encode_dss_signature(r_, s_) != sig:
                    return False          # high-s or non-canonical DER: malleated
                ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), self.pubs[alg]).verify(
                    sig, tbs, ec.ECDSA(hashes.SHA384()))
            elif alg == ALG_MLDSA:
                mldsa.MLDSA87PublicKey.from_public_bytes(self.pubs[alg]).verify(sig, tbs)
            elif alg == ALG_SLHDSA:
                slh.verify(self.pubs[alg], tbs, sig)
            else:
                return False
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False
        except Exception:  # noqa: BLE001  (pqcrypto raises its own error type)
            return False

    def verify(self, msg: bytes, blob: bytes, context: bytes, required: list[str],
               fast_allowed: bool = True, min_mode: str = MODE_FAST) -> str:
        """Raises SignatureError unless valid. Returns the verified mode.
        `required` is the policy's list of non-revoked algorithms."""
        if not required:
            raise SignatureError("policy leaves no usable signature algorithm")
        mode = signature_mode(blob)
        if min_mode == MODE_NORMAL and mode != MODE_NORMAL:
            raise SignatureError("a normal-mode signature is required here")
        need = required_for(mode, required, fast_allowed)
        try:
            r = Reader(blob)
            r.u8()
            n = r.u8()
            sigs: dict[str, bytes] = {}
            for _ in range(n):
                alg = r.blob(64).decode("ascii")
                sig = r.blob(128 * 1024)
                if alg in sigs:
                    raise SignatureError("duplicate signature algorithm")
                sigs[alg] = sig
            r.expect_end()
        except (FormatError, UnicodeDecodeError) as e:
            raise SignatureError("malformed signature") from e
        if any(a not in MODE_ALGS[mode] for a in sigs):
            raise SignatureError("signature carries an algorithm outside its mode")
        tbs = _tbs(context, mode, msg)
        for alg in need:
            if alg not in sigs:
                raise SignatureError(f"missing {alg} signature")
            if not self._verify_one(alg, tbs, sigs[alg]):
                raise SignatureError(f"invalid {alg} signature")
        return mode


class HybridSigningKey:
    def __init__(self, ecdsa_der: bytes, mldsa_seed: bytes, slh_sk: bytes, slh_pk: bytes):
        self._ec = serialization.load_der_private_key(ecdsa_der, None)
        self._ml = mldsa.MLDSA87PrivateKey.from_seed_bytes(mldsa_seed)
        self._slh_sk = slh_sk
        self._slh_pk = slh_pk
        self._ecdsa_der = ecdsa_der
        self._mldsa_seed = mldsa_seed

    @classmethod
    def generate(cls) -> "HybridSigningKey":
        e = ec.generate_private_key(ec.SECP384R1())
        der = e.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption())
        m = mldsa.MLDSA87PrivateKey.generate()
        spk, ssk = slh.keygen()
        return cls(der, m.private_bytes_raw(), ssk, spk)

    def to_dict(self) -> dict:
        return {"ecdsa": b64e(self._ecdsa_der), "mldsa": b64e(self._mldsa_seed),
                "slh_sk": b64e(self._slh_sk), "slh_pk": b64e(self._slh_pk)}

    @classmethod
    def from_dict(cls, d: dict) -> "HybridSigningKey":
        return cls(b64d(d["ecdsa"]), b64d(d["mldsa"]), b64d(d["slh_sk"]), b64d(d["slh_pk"]))

    def verify_key(self) -> HybridVerifyKey:
        return HybridVerifyKey({
            ALG_ECDSA: self._ec.public_key().public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint),
            ALG_MLDSA: self._ml.public_key().public_bytes_raw(),
            ALG_SLHDSA: self._slh_pk,
        })

    def sign(self, msg: bytes, context: bytes, mode: str = MODE_NORMAL, _algs=None) -> bytes:
        # _algs: tests only, to build signatures missing a component
        algs = MODE_ALGS[check_mode(mode)] if _algs is None else _algs
        tbs = _tbs(context, mode, msg)
        w = Writer().u8(_MODE_IDS[mode]).u8(len(algs))
        for alg in algs:
            if alg == ALG_ECDSA:
                r_, s_ = decode_dss_signature(self._ec.sign(tbs, ec.ECDSA(hashes.SHA384())))
                sig = encode_dss_signature(r_, min(s_, P384_N - s_))
            elif alg == ALG_MLDSA:
                sig = self._ml.sign(tbs)
            elif alg == ALG_SLHDSA:
                sig = slh.sign(self._slh_sk, tbs)
            else:
                raise ValueError(alg)
            w.blob(alg.encode("ascii")).blob(sig)
        return w.getvalue()
