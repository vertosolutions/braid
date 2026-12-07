"""Assumption health: a signed, versioned policy saying which strands and
signature algorithms are healthy, degraded or revoked.

Rules enforced by PolicyStore:
- a new policy must verify under every signature algorithm the *currently
  trusted* policy still accepts (a policy cannot vouch for itself);
- its version must be strictly greater than the one held (no rollback);
- the whole chain of accepted policies is persisted and replayed on load, so a
  restart neither rolls back nor fails: a policy signed after an algorithm was
  revoked is checked against the policy that revoked it, exactly as before.
"""
from __future__ import annotations

import json
import os
import time

from .encoding import b64d, b64e, canonical_json, safe_json_loads
from .errors import FormatError, PolicyError, SignatureError
from .primitives import CIPHER_AES, CIPHER_CASCADE
from .signatures import ALL_ALGS, MODE_ALGS, MODE_FAST, MODE_NORMAL, HybridSigningKey, HybridVerifyKey
from .strands import (STRAND_CLASSICAL, STRAND_CODE, STRAND_IDS, STRAND_LATTICE, STRAND_NAMES,
                      STRAND_RELAY)

HEALTHY, DEGRADED, REVOKED = "healthy", "degraded", "revoked"
STATUSES = (HEALTHY, DEGRADED, REVOKED)
TIER_ORDER = ("standard", "high", "maximum")
TIER_STRANDS = {
    "standard": (STRAND_CLASSICAL, STRAND_LATTICE),
    "high": (STRAND_CLASSICAL, STRAND_LATTICE, STRAND_CODE),
    "maximum": (STRAND_CLASSICAL, STRAND_LATTICE, STRAND_CODE, STRAND_RELAY),
}
TIER_CIPHER = {"standard": CIPHER_AES, "high": CIPHER_AES, "maximum": CIPHER_CASCADE}
POLICY_CONTEXT = b"policy"


def tier_max(*tiers: str) -> str:
    return max((t for t in tiers if t), key=TIER_ORDER.index)


class Policy:
    def __init__(self, body: dict):
        self._validate(body)
        self.body = body

    @staticmethod
    def _validate(b: dict) -> None:
        try:
            if b["format"] != "braid-policy/1":
                raise FormatError("unknown policy format")
            if type(b["version"]) is not int or b["version"] < 0:
                raise FormatError("bad version")
            if set(b["strands"]) != set(STRAND_IDS):
                raise FormatError("policy must list every strand")
            if set(b["signatures"]) != set(ALL_ALGS):
                raise FormatError("policy must list every signature algorithm")
            if any(v not in STATUSES for v in list(b["strands"].values()) + list(b["signatures"].values())):
                raise FormatError("bad status")
            if b["min_tier"] not in TIER_ORDER:
                raise FormatError("bad min_tier")
            if not isinstance(b.get("fast_signatures", True), bool):
                raise FormatError("bad fast_signatures")
        except (KeyError, TypeError, AttributeError) as e:
            raise FormatError("malformed policy") from e

    @classmethod
    def bootstrap(cls) -> "Policy":
        """Version 0: everything healthy. Used until a signed policy arrives."""
        return cls({
            "format": "braid-policy/1", "version": 0, "issued": 0,
            "strands": {n: HEALTHY for n in STRAND_IDS},
            "signatures": {a: HEALTHY for a in ALL_ALGS},
            "min_tier": "standard",
        })

    @property
    def version(self) -> int:
        return self.body["version"]

    def strand_status(self, strand_id: int) -> str:
        return self.body["strands"][STRAND_NAMES[strand_id]]

    def required_sig_algs(self) -> list[str]:
        algs = [a for a in ALL_ALGS if self.body["signatures"][a] != REVOKED]
        if not any(self.body["signatures"][a] == HEALTHY for a in algs):
            raise PolicyError("no healthy signature algorithm left")
        return algs

    def min_tier(self) -> str:
        return self.body["min_tier"]

    def fast_signatures_allowed(self) -> bool:
        """Fast mode = ECDSA + ML-DSA. Off if the authority says so or if
        either of those algorithms is revoked."""
        sigs = self.body["signatures"]
        return (self.body.get("fast_signatures", True)
                and all(sigs[a] != REVOKED for a in MODE_ALGS[MODE_FAST]))


class PolicyAuthority:
    def __init__(self, key: HybridSigningKey):
        self.key = key

    @classmethod
    def generate(cls) -> "PolicyAuthority":
        return cls(HybridSigningKey.generate())

    def verify_key(self) -> HybridVerifyKey:
        return self.key.verify_key()

    def issue(self, version: int, strands: dict | None = None, signatures: dict | None = None,
              min_tier: str = "standard", fast_signatures: bool = True) -> bytes:
        body = Policy.bootstrap().body
        body.update(version=version, issued=int(time.time()), min_tier=min_tier)
        if not fast_signatures:
            body["fast_signatures"] = False
        body["strands"].update(strands or {})
        body["signatures"].update(signatures or {})
        Policy(body)  # validate
        sig = self.key.sign(canonical_json(body), POLICY_CONTEXT)
        return canonical_json({"body": body, "sig": b64e(sig)})


CHAIN_FORMAT = "braid-policy-chain/1"


class PolicyStore:
    def __init__(self, authority: HybridVerifyKey, path: str | None = None):
        self.authority = authority
        self.path = path
        self.current = Policy.bootstrap()
        self.chain: list[bytes] = []
        if path and os.path.exists(path):
            with open(path, "rb") as f:
                raw = f.read()
            # Re-verify every link on load; the file is not trusted just because it is local.
            try:
                doc = safe_json_loads(raw)
            except FormatError as e:
                raise PolicyError("policy file is corrupted") from e
            links = ([s.encode() for s in doc["chain"]]
                     if isinstance(doc, dict) and doc.get("format") == CHAIN_FORMAT else [raw])
            for link in links:
                self._accept(link, against=self.current, allow_equal=False, persist=False)

    def update(self, signed: bytes) -> Policy:
        return self._accept(signed, against=self.current, allow_equal=False)

    def _accept(self, signed: bytes, against: Policy, allow_equal: bool,
                persist: bool = True) -> Policy:
        try:
            doc = safe_json_loads(signed)
            body, sig = doc["body"], b64d(doc["sig"])
        except (ValueError, KeyError, TypeError, FormatError) as e:
            raise PolicyError("malformed signed policy") from e
        new = Policy(body)
        try:
            self.authority.verify(canonical_json(body), sig, POLICY_CONTEXT,
                                  against.required_sig_algs(), min_mode=MODE_NORMAL)
        except SignatureError as e:
            raise PolicyError(f"policy signature rejected: {e}") from e
        if new.version < against.version or (new.version == against.version and not allow_equal):
            raise PolicyError(f"rollback refused: have v{against.version}, got v{new.version}")
        self.current = new
        self.chain.append(bytes(signed))
        if self.path and persist:
            from .fsutil import write_private
            write_private(self.path, canonical_json(
                {"format": CHAIN_FORMAT, "chain": [s.decode() for s in self.chain]}))
        return new
