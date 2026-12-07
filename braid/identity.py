"""Identities and signed public key bundles.

A bundle carries one public key per strand plus the hybrid verify key, and is
self-signed with all three signature schemes. A self-signature proves
possession only: trust comes from pinning the bundle's fingerprint (compared
out of band) or from an authority endorsement.
"""
from __future__ import annotations

import time

from .encoding import b64d, b64e, canonical_json, safe_json_loads
from .errors import FormatError, PolicyError
from .policy import TIER_ORDER, Policy
from .primitives import random_bytes, sha256
from .relay import RelayEnrollment, RelayNetwork
from .signatures import MODE_NORMAL, HybridSigningKey, HybridVerifyKey
from .strands import KEMS, STRAND_IDS, STRAND_NAMES, STRAND_RELAY

BUNDLE_CONTEXT = b"bundle"


class PublicBundle:
    def __init__(self, body: dict, sig: bytes):
        try:
            if body["format"] != "braid-bundle/1" or body["tier"] not in TIER_ORDER:
                raise FormatError("bad bundle")
            if not isinstance(body["name"], str) or not 1 <= len(body["name"]) <= 256:
                raise FormatError("bad bundle name")
            self._vk = HybridVerifyKey.from_dict(body["sig_key"])
            self._kem = {STRAND_IDS[n]: b64d(v) for n, v in body["kem"].items()}
            if set(self._kem) != set(KEMS):
                raise FormatError("bundle must carry every KEM strand key")
            relay = body.get("relay")
            if relay is not None:
                rl, k = relay["relays"], relay["threshold"]
                if not (isinstance(relay["device_id"], str) and isinstance(rl, list)
                        and all(isinstance(x, str) and 0 < len(x) <= 256 for x in rl)
                        and len(set(rl)) == len(rl) and type(k) is int
                        and 2 <= k <= len(rl) <= 255):
                    raise FormatError("bad relay section")
            elif body["tier"] == "maximum":
                raise FormatError("maximum tier bundle needs a relay section")
        except (KeyError, TypeError, ValueError, AttributeError) as e:
            raise FormatError("malformed bundle") from e
        self.body = body
        self.sig = sig

    @property
    def name(self) -> str:
        return self.body["name"]

    @property
    def tier(self) -> str:
        return self.body["tier"]

    @property
    def fingerprint(self) -> bytes:
        return sha256(canonical_json(self.body))

    @property
    def relay(self) -> dict | None:
        return self.body.get("relay")

    def verify_key(self) -> HybridVerifyKey:
        return self._vk

    def kem_pub(self, strand_id: int) -> bytes:
        if strand_id == STRAND_RELAY:
            if self.relay is None:
                raise PolicyError("recipient has no relay enrolment")
            return canonical_json(self.relay)
        return self._kem[strand_id]

    def verify(self, policy: Policy) -> None:
        self._vk.verify(canonical_json(self.body), self.sig, BUNDLE_CONTEXT,
                        policy.required_sig_algs(), min_mode=MODE_NORMAL)

    def to_bytes(self) -> bytes:
        return canonical_json({"body": self.body, "sig": b64e(self.sig)})

    @classmethod
    def from_bytes(cls, data: bytes) -> "PublicBundle":
        try:
            d = safe_json_loads(data)
            return cls(d["body"], b64d(d["sig"]))
        except (ValueError, KeyError, TypeError) as e:
            raise FormatError("malformed bundle") from e


class Identity:
    def __init__(self, name: str, tier: str, sig_key: HybridSigningKey,
                 kem_keys: dict[int, tuple[bytes, bytes]], relay: RelayEnrollment | None,
                 created: int):
        self.name = name
        self.tier = tier
        self.sig_key = sig_key
        self.kem_keys = kem_keys
        self.relay = relay
        self.created = created
        self._bundle: PublicBundle | None = None

    @classmethod
    def generate(cls, name: str, tier: str = "high", network: RelayNetwork | None = None,
                 relay_ids: list[str] | None = None, threshold: int = 2) -> "Identity":
        if tier not in TIER_ORDER:
            raise ValueError("unknown tier")
        kem_keys = {sid: kem.generate() for sid, kem in KEMS.items()}
        relay = None
        if network is not None:
            ids = relay_ids or sorted(network.relays)
            relay = RelayEnrollment(device_id="dev-" + random_bytes(8).hex(), threshold=threshold)
            for rid in ids:
                relay.keys[rid] = network.get(rid).enroll(relay.device_id)
            if not (2 <= threshold <= len(ids)):
                raise ValueError("threshold must satisfy 2 <= k <= number of relays")
        if tier == "maximum" and relay is None:
            raise ValueError("maximum tier requires relay enrolment (pass network=)")
        return cls(name, tier, HybridSigningKey.generate(), kem_keys, relay, int(time.time()))

    def bundle(self) -> PublicBundle:
        if self._bundle is None:
            body = {
                "format": "braid-bundle/1", "name": self.name, "tier": self.tier,
                "created": self.created,
                "sig_key": self.sig_key.verify_key().to_dict(),
                "kem": {STRAND_NAMES[sid]: b64e(pk) for sid, (pk, _) in self.kem_keys.items()},
            }
            if self.relay is not None:
                body["relay"] = {"device_id": self.relay.device_id,
                                 "relays": self.relay.relay_ids,
                                 "threshold": self.relay.threshold}
            self._bundle = PublicBundle(body, self.sig_key.sign(canonical_json(body), BUNDLE_CONTEXT))
        return self._bundle

    def kem_priv(self, strand_id: int) -> bytes:
        return self.kem_keys[strand_id][1]

    # ---- persistence (private keys are themselves sealed with a local Braid lock)
    def to_bytes(self) -> bytes:
        d = {
            "format": "braid-identity/1", "name": self.name, "tier": self.tier,
            "created": self.created, "sig_key": self.sig_key.to_dict(),
            "kem": {STRAND_NAMES[s]: [b64e(pk), b64e(sk)] for s, (pk, sk) in self.kem_keys.items()},
            "relay": None if self.relay is None else {
                "device_id": self.relay.device_id, "threshold": self.relay.threshold,
                "keys": {r: b64e(k) for r, k in self.relay.keys.items()}},
        }
        return canonical_json(d)

    @classmethod
    def from_bytes(cls, data: bytes) -> "Identity":
        import json
        d = json.loads(data)
        if d.get("format") != "braid-identity/1":
            raise FormatError("not a Braid identity")
        relay = None
        if d["relay"]:
            relay = RelayEnrollment(d["relay"]["device_id"], d["relay"]["threshold"],
                                    {r: b64d(k) for r, k in d["relay"]["keys"].items()})
        kem = {STRAND_IDS[n]: (b64d(pk), b64d(sk)) for n, (pk, sk) in d["kem"].items()}
        return cls(d["name"], d["tier"], HybridSigningKey.from_dict(d["sig_key"]), kem, relay,
                   d["created"])

    def save(self, path: str, passphrase: str, device_secret: bytes | None = None) -> None:
        from .container import lock
        from .fsutil import write_private
        write_private(path, lock(self.to_bytes(), passphrase=passphrase, device_secret=device_secret))

    @classmethod
    def load(cls, path: str, passphrase: str, device_secret: bytes | None = None) -> "Identity":
        from .container import unlock
        with open(path, "rb") as f:
            return cls.from_bytes(unlock(f.read(), passphrase=passphrase,
                                         device_secret=device_secret))
