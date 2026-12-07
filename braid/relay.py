"""The secret-shared strand: a random secret, Shamir-split k-of-n, one share per relay.

Each device shares a long-term symmetric key with each relay (set up at
enrolment, ideally out of band). The sender seals share i to relay i; relay i
opens it and re-seals it to the recipient. Fewer than k relays learn nothing
about the secret. No public-key maths is involved anywhere on this path.

Relays here are in-process objects behind a small interface (deposit/fetch);
a networked deployment would put the same interface behind HTTPS.
"""
from __future__ import annotations

import itertools
from dataclasses import dataclass, field

from . import shamir
from .encoding import Reader, Writer, lp
from .errors import AuthenticationError, FormatError, RelayError
from .primitives import ct_eq, hmac256, open_simple, random_bytes, seal_simple

SECRET_LEN = 32
MAX_SUBSET_TRIALS = 512


def _aad(direction: bytes, transfer_id: bytes, sender: str, recipient: str, index: int,
         relay_id: str) -> bytes:
    return lp(b"braid-v1 relay", direction, transfer_id, sender.encode(), recipient.encode(),
              bytes([index]), relay_id.encode())


def fetch_proof(device_key: bytes, transfer_id: bytes, recipient: str, relay_id: str) -> bytes:
    """Proves to a relay that the fetcher holds the recipient's device<->relay key.
    Without it anyone who saw the key section could drain the mailbox (relays
    delete on read) and lock the real recipient out."""
    return hmac256(device_key, lp(b"braid-v1 relay fetch", transfer_id, recipient.encode(),
                                  relay_id.encode()))


class Relay:
    def __init__(self, relay_id: str, operator: str = "", delete_on_read: bool = True):
        self.id = relay_id
        self.operator = operator
        self.delete_on_read = delete_on_read
        self._device_keys: dict[str, bytes] = {}
        self._mailbox: dict[tuple[bytes, str], tuple[int, str, bytes]] = {}
        # Everything this relay ever saw in the clear. Used by the pentest to model
        # a compromised relay operator.
        self.observed_shares: list[tuple[bytes, int, bytes]] = []

    def enroll(self, device_id: str) -> bytes:
        if device_id in self._device_keys:
            raise RelayError("device already enrolled")
        key = random_bytes(32)
        self._device_keys[device_id] = key
        return key

    def deposit(self, transfer_id: bytes, sender: str, recipient: str, index: int,
                envelope: bytes) -> None:
        ks = self._device_keys.get(sender)
        kr = self._device_keys.get(recipient)
        if ks is None or kr is None:
            raise RelayError(f"relay {self.id}: unknown device")
        share = open_simple(ks, envelope, _aad(b"up", transfer_id, sender, recipient, index, self.id))
        self.observed_shares.append((transfer_id, index, share))
        down = seal_simple(kr, share, _aad(b"down", transfer_id, sender, recipient, index, self.id))
        self._mailbox[(transfer_id, recipient)] = (index, sender, down)

    def fetch(self, transfer_id: bytes, recipient: str, proof: bytes):
        kr = self._device_keys.get(recipient)
        if kr is None or not ct_eq(proof, fetch_proof(kr, transfer_id, recipient, self.id)):
            raise RelayError(f"relay {self.id}: fetch not authorised")
        item = self._mailbox.get((transfer_id, recipient))
        if item is not None and self.delete_on_read:
            del self._mailbox[(transfer_id, recipient)]
        return item


class RelayNetwork:
    """Directory of reachable relays (a stand-in for the network transport)."""

    def __init__(self, relays: list[Relay]):
        self.relays = {r.id: r for r in relays}

    def get(self, relay_id: str) -> Relay:
        r = self.relays.get(relay_id)
        if r is None:
            raise RelayError(f"relay {relay_id} unreachable")
        return r


@dataclass
class RelayEnrollment:
    device_id: str
    threshold: int
    keys: dict[str, bytes] = field(default_factory=dict)  # relay_id -> device<->relay key
    # Shares already fetched (relays delete on read), so an object can be reopened.
    cache: dict[bytes, list[tuple[int, bytes]]] = field(default_factory=dict)

    @property
    def relay_ids(self) -> list[str]:
        return sorted(self.keys)


def encode_ct(transfer_id: bytes, sender: str, threshold: int, relay_ids: list[str]) -> bytes:
    w = Writer().blob(transfer_id).blob(sender.encode()).u8(threshold).u8(len(relay_ids))
    for r in relay_ids:
        w.blob(r.encode())
    return w.getvalue()


def decode_ct(ct: bytes) -> tuple[bytes, str, int, list[str]]:
    r = Reader(ct)
    tid = r.blob(64)
    sender = r.text(256)
    k = r.u8()
    n = r.u8()
    relays = [r.text(256) for _ in range(n)]
    r.expect_end()
    if len(tid) != 16 or not (2 <= k <= n) or len(set(relays)) != n:
        raise FormatError("bad relay strand")
    return tid, sender, k, relays


def encap(network: RelayNetwork, sender: RelayEnrollment, recipient_device: str,
          recipient_relays: list[str], threshold: int) -> tuple[bytes, bytes]:
    relays = [r for r in recipient_relays if r in sender.keys]
    if len(relays) < threshold or threshold < 2:
        raise RelayError("sender and recipient do not share enough relays")
    secret = random_bytes(SECRET_LEN)
    tid = random_bytes(16)
    for (x, share), rid in zip(shamir.split(secret, threshold, len(relays)), relays):
        env = seal_simple(sender.keys[rid], share,
                          _aad(b"up", tid, sender.device_id, recipient_device, x, rid))
        network.get(rid).deposit(tid, sender.device_id, recipient_device, x, env)
    return encode_ct(tid, sender.device_id, threshold, relays), secret


def decap_candidates(network: RelayNetwork, me: RelayEnrollment, ct: bytes):
    """Yield candidate secrets. More than one only if more than k shares arrived,
    in which case a tampering relay is tolerated by trying k-subsets; the caller's
    key check picks the right one."""
    tid, sender, k, relays = decode_ct(ct)
    shares = me.cache.get(tid)
    if shares is None:
        shares = []
        for x_expected, rid in enumerate(relays, start=1):
            if rid not in me.keys:
                continue
            try:
                item = network.get(rid).fetch(tid, me.device_id,
                                              fetch_proof(me.keys[rid], tid, me.device_id, rid))
            except RelayError:
                continue
            if item is None:
                continue
            x, item_sender, down = item
            if x != x_expected or item_sender != sender:
                continue
            try:
                share = open_simple(me.keys[rid], down,
                                    _aad(b"down", tid, sender, me.device_id, x, rid))
            except AuthenticationError:
                continue
            shares.append((x, share))
        if shares:
            me.cache[tid] = shares
    if len(shares) < k:
        raise RelayError(f"only {len(shares)} of {k} required shares available")
    seen = set()
    for i, subset in enumerate(itertools.combinations(shares, k)):
        if i >= MAX_SUBSET_TRIALS:
            break
        s = shamir.combine(list(subset))
        if s not in seen:
            seen.add(s)
            yield s
