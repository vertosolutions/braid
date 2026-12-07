"""The Braid object format: braided key transport + chunked AEAD.

Wire layout
-----------
    MAGIC "BRD\\x01"
    u32 len | CORE           immutable data header (cipher, chunk size, object id, flags, sender,
                             data-key commitment)
    u32 len | KEY SECTION    how the data key DK is protected (replaceable: "rewrap")
    RECORD*                  u8 final | u32 len | AEAD ciphertext   (STREAM construction)
    [u32 len | SIGNATURE]    hybrid signature over MAGIC|CORE|RECORDS (if flagged)

Key hierarchy
-------------
    public mode:  ss_i = KEM_i.decap(...)     for every strand in the key section
                  T    = SHA-512(core, recipient fp, mode, tier, (id, pk_i, ct_i)...)
                  PRK  = HKDF-Extract(salt=T, ikm = lp(id_1||ss_1, ..., id_n||ss_n))
                  KEK  = HKDF-Expand(PRK, "kek");  check = HMAC(HKDF-Expand(PRK,"kek-check"), T)
    local mode:   same, with ss from Argon2id(passphrase), a device secret, and/or
                  a k-of-n custodian-split secret. No public-key maths at rest.
    DK  = random 256-bit, wrapped under KEK (AEAD, aad = T)
    commit = HMAC-SHA-256(DK, "braid-v1 dk-commit" | object id), stored in CORE
    data key = HKDF(DK, salt = H(core)) ; chunk nonce = final_flag | 0^3 | counter64

The commitment matters because AES-GCM-SIV and ChaCha20-Poly1305 are not key-
committing: without it a malicious sender could build records that decrypt
validly, to different content, under two data keys, and hand each recipient
(or later a judge) a different one while the signature still verifies. CORE is
signed and bound into every key-section transcript, so the commitment pins
exactly one DK, and therefore one plaintext, to the object.

Because DK is wrapped rather than derived, re-protecting an object (new
recipient, new strands after a policy change, new passphrase, or converting a
received object to at-rest local protection) rewrites only the key section.
"""
from __future__ import annotations

import hashlib
import io
import itertools
import struct
from dataclasses import dataclass, field
from typing import BinaryIO

from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from . import relay as relay_strand
from . import shamir
from .encoding import Reader, Writer, lp
from .errors import AuthenticationError, BraidError, FormatError, PolicyError, SignatureError
from .identity import Identity, PublicBundle
from .policy import (HEALTHY, REVOKED, TIER_CIPHER, TIER_ORDER, TIER_STRANDS, Policy,
                     tier_max)
from .primitives import (CIPHER_AES, CIPHER_CASCADE, CIPHER_NAMES, NONCE_LEN, TAG_OVERHEAD,
                         aead_decrypt, aead_encrypt, ct_eq, hkdf_expand, hkdf_extract, hmac256,
                         key_len, open_simple, random_bytes, seal_simple, sha512)
from .relay import RelayNetwork
from .signatures import MODE_FAST, MODE_NORMAL, check_mode, signature_mode
from .strands import KEMS, STRAND_NAMES, STRAND_RELAY

MAGIC = b"BRD\x01"
VERSION = 2          # 2: CORE carries a data-key commitment
LEGACY_VERSION = 1   # read only for unsigned, single, local-mode objects (your own files)
MODE_PUBLIC, MODE_LOCAL, MODE_MULTI = 1, 2, 3
MAX_RECIPIENTS = 32
TIER_IDS = {"standard": 1, "high": 2, "maximum": 3}
TIER_BY_ID = {v: k for k, v in TIER_IDS.items()}
FLAG_SIGNED = 0x01
DEFAULT_CHUNK = 64 * 1024
MIN_CHUNK, MAX_CHUNK = 64, 16 * 1024 * 1024
MAX_CORE, MAX_KEYSEC, MAX_SIG = 1024, 1024 * 1024, 256 * 1024
OBJECT_CONTEXT = b"object"

F_PASSPHRASE, F_DEVICE, F_CUSTODY = 0x01, 0x02, 0x04
# Argon2id bounds: floor follows OWASP guidance; ceiling stops a hostile header
# from making the reader allocate unbounded memory.
ARGON2_DEFAULT = (64 * 1024, 3, 4)     # memory KiB, iterations, lanes
ARGON2_MIN = (19 * 1024, 2, 1)
ARGON2_MAX = (1024 * 1024, 10, 16)  # 1 GiB cap: a hostile header must not exhaust memory


# --------------------------------------------------------------------------- core
def dk_commitment(dk: bytes, object_id: bytes) -> bytes:
    return hmac256(dk, lp(b"braid-v1 dk-commit", object_id))


@dataclass(frozen=True)
class Core:
    cipher: int
    chunk_size: int
    object_id: bytes
    flags: int
    sender_fp: bytes
    dk_commit: bytes = b""
    version: int = VERSION

    def encode(self) -> bytes:
        w = (Writer().u8(self.version).u8(self.cipher).u32(self.chunk_size).blob(self.object_id)
             .u8(self.flags).blob(self.sender_fp))
        if self.version >= 2:
            w.blob(self.dk_commit)
        return w.getvalue()

    @classmethod
    def decode(cls, b: bytes) -> "Core":
        r = Reader(b)
        version = r.u8()
        if version not in (VERSION, LEGACY_VERSION):
            raise FormatError("unsupported version")
        cipher = r.u8()
        chunk = r.u32()
        oid = r.blob(64)
        flags = r.u8()
        sfp = r.blob(64)
        commit = r.blob(64) if version >= 2 else b""
        r.expect_end()
        if cipher not in CIPHER_NAMES or not (MIN_CHUNK <= chunk <= MAX_CHUNK) or len(oid) != 32:
            raise FormatError("bad core")
        if flags & ~FLAG_SIGNED or len(sfp) != (32 if flags & FLAG_SIGNED else 0):
            raise FormatError("bad flags")
        if version >= 2 and len(commit) != 32:
            raise FormatError("bad data-key commitment")
        return cls(cipher, chunk, oid, flags, sfp, commit, version)


def _check_dk(core: Core, dk: bytes) -> None:
    """Every recovered data key must match the commitment in the (signed) core."""
    if core.version < 2:
        return
    if not ct_eq(dk_commitment(dk, core.object_id), core.dk_commit):
        raise AuthenticationError("data key does not match the object's commitment")


def _check_legacy(core: Core, keysec: bytes) -> None:
    """Version-1 objects have no data-key commitment. Accept them only where
    equivocation is impossible: one local key section, no signature."""
    if core.version >= 2:
        return
    if core.flags & FLAG_SIGNED or keysec[:1] != bytes([MODE_LOCAL]):
        raise FormatError("object made by an older Braid prototype without key commitment; "
                          "ask the sender to re-encrypt it")


# ------------------------------------------------------------- protection targets
@dataclass
class ToRecipient:
    bundle: PublicBundle
    tier: str | None = None
    policy: Policy | None = None
    expected_fingerprint: bytes | None = None
    sender: Identity | None = None          # needed for the relay strand
    network: RelayNetwork | None = None     # needed for the relay strand


@dataclass
class ToLocal:
    passphrase: str | None = None
    device_secret: bytes | None = None
    custodians: dict[str, bytes] | None = None   # custodian id -> 32-byte wrapping key
    threshold: int | None = None
    argon2: tuple[int, int, int] = ARGON2_DEFAULT


@dataclass
class AsRecipient:
    identity: Identity
    policy: Policy | None = None
    network: RelayNetwork | None = None
    require_tier: str | None = None


@dataclass
class AsLocal:
    passphrase: str | None = None
    device_secret: bytes | None = None
    custodians: dict[str, bytes] | None = None


@dataclass
class OpenResult:
    mode: str
    cipher: str
    tier: str | None = None
    strands: list[str] = field(default_factory=list)
    signed: bool = False
    sender_verified: bool = False
    sender_fingerprint: str | None = None
    recipients: int = 1
    signature_mode: str | None = None   # "normal" | "fast"; trusted only if sender_verified
    warnings: list[str] = field(default_factory=list)


# ------------------------------------------------------------------ key derivation
def _kek(T: bytes, secrets: list[tuple[int, bytes]], cipher: int) -> tuple[bytes, bytes]:
    prk = hkdf_extract(T, lp(*[bytes([sid]) + ss for sid, ss in secrets]))
    kek = hkdf_expand(prk, b"braid-v1 kek", key_len(cipher))
    check = hmac256(hkdf_expand(prk, b"braid-v1 kek-check", 32), T)
    return kek, check


def _data_key(dk: bytes, core_bytes: bytes, cipher: int) -> bytes:
    prk = hkdf_extract(sha512(b"braid-v1 data", core_bytes), dk)
    return hkdf_expand(prk, b"braid-v1 chunk-key", key_len(cipher))


def _wrap(cipher: int, kek: bytes, dk: bytes, T: bytes) -> bytes:
    nonce = random_bytes(NONCE_LEN)
    return nonce + aead_encrypt(cipher, kek, nonce, dk, T)


def _unwrap(cipher: int, kek: bytes, blob: bytes, T: bytes) -> bytes:
    if len(blob) < NONCE_LEN:
        raise AuthenticationError()
    dk = aead_decrypt(cipher, kek, blob[:NONCE_LEN], blob[NONCE_LEN:], T)
    if len(dk) != 32:
        raise AuthenticationError()
    return dk


# ------------------------------------------------------------ public key section
def _public_T(core_bytes: bytes, tier: str, rfp: bytes, bundle: PublicBundle,
              entries: list[tuple[int, bytes]]) -> bytes:
    parts = [b"braid-v1 transcript", core_bytes, bytes([MODE_PUBLIC, TIER_IDS[tier]]), rfp]
    for sid, ct in entries:
        parts += [bytes([sid]), bundle.kem_pub(sid), ct]
    return sha512(*parts)


def _choose_strands(tier: str, policy: Policy, have_relay: bool) -> tuple[str, list[int]]:
    """Start at the requested tier and escalate until the healthy-strand rule holds:
    at least two non-revoked strands, at least one of them healthy."""
    for t in TIER_ORDER[TIER_ORDER.index(tier):]:
        strands = [s for s in TIER_STRANDS[t] if policy.strand_status(s) != REVOKED]
        if STRAND_RELAY in strands and not have_relay:
            continue
        if len(strands) >= 2 and any(policy.strand_status(s) == HEALTHY for s in strands):
            return t, strands
    raise PolicyError("policy leaves no tier with enough healthy strands")


def _build_public(core: Core, core_bytes: bytes, dk: bytes, to: ToRecipient) -> bytes:
    policy = to.policy or Policy.bootstrap()
    b = to.bundle
    b.verify(policy)
    if to.expected_fingerprint is not None and not ct_eq(b.fingerprint, to.expected_fingerprint):
        raise PolicyError("recipient fingerprint does not match the pinned value")
    tier = tier_max(to.tier or b.tier, b.tier, policy.min_tier())
    have_relay = bool(b.relay and to.network and to.sender and to.sender.relay)
    tier, strands = _choose_strands(tier, policy, have_relay)
    if TIER_CIPHER[tier] == CIPHER_CASCADE and core.cipher != CIPHER_CASCADE:
        raise PolicyError("maximum tier needs the cascade cipher; this object must be re-encrypted")
    entries, secrets = [], []
    for sid in strands:
        if sid == STRAND_RELAY:
            ct, ss = relay_strand.encap(to.network, to.sender.relay, b.relay["device_id"],
                                        b.relay["relays"], b.relay["threshold"])
        else:
            ct, ss = KEMS[sid].encap(b.kem_pub(sid))
        entries.append((sid, ct))
        secrets.append((sid, ss))
    T = _public_T(core_bytes, tier, b.fingerprint, b, entries)
    kek, check = _kek(T, secrets, core.cipher)
    w = Writer().u8(MODE_PUBLIC).u8(TIER_IDS[tier]).blob(b.fingerprint).u8(len(entries))
    for sid, ct in entries:
        w.u8(sid).blob(ct)
    return w.blob(check).blob(_wrap(core.cipher, kek, dk, T)).getvalue()


def _open_public(core: Core, core_bytes: bytes, r: Reader, as_: AsRecipient,
                 res: OpenResult) -> bytes:
    policy = as_.policy or Policy.bootstrap()
    me = as_.identity
    tier_id = r.u8()
    if tier_id not in TIER_BY_ID:
        raise FormatError("bad tier")
    tier = TIER_BY_ID[tier_id]
    rfp = r.blob(64)
    n = r.u8()
    entries = []
    for _ in range(n):
        sid = r.u8()
        if sid not in STRAND_NAMES:
            raise FormatError("unknown strand")
        entries.append((sid, r.blob(256 * 1024)))
    check = r.blob(64)
    wrapped = r.blob(256)
    r.expect_end()
    ids = [s for s, _ in entries]
    if len(set(ids)) != len(ids) or ids != sorted(ids) or len(ids) < 2:
        raise FormatError("bad strand list")
    if not ct_eq(rfp, me.bundle().fingerprint):
        raise AuthenticationError("object is not addressed to this identity")

    # Downgrade protection: what the *recipient* requires, not what the header claims.
    required = tier_max(as_.require_tier or me.tier, me.tier, policy.min_tier())
    need = {s for s in TIER_STRANDS[required] if policy.strand_status(s) != REVOKED}
    if TIER_ORDER.index(tier) < TIER_ORDER.index(required) or not need.issubset(ids):
        raise PolicyError(f"object protected below required tier '{required}'")
    if TIER_CIPHER[required] == CIPHER_CASCADE and core.cipher != CIPHER_CASCADE:
        raise PolicyError("object cipher below required tier")
    if not any(policy.strand_status(s) == HEALTHY for s in ids):
        raise PolicyError("object uses no healthy strand")

    res.tier = tier
    res.strands = [STRAND_NAMES[s] for s in ids]
    for s in ids:
        st = policy.strand_status(s)
        if st != HEALTHY:
            res.warnings.append(f"strand {STRAND_NAMES[s]} is {st}: rewrap recommended")

    per_strand: list[list[tuple[int, bytes]]] = []
    for sid, ct in entries:
        if sid == STRAND_RELAY:
            if me.relay is None or as_.network is None:
                raise PolicyError("relay strand present but no relay access configured")
            per_strand.append([(sid, s) for s in
                               relay_strand.decap_candidates(as_.network, me.relay, ct)])
        else:
            per_strand.append([(sid, KEMS[sid].decap(me.kem_priv(sid), ct))])
    T = _public_T(core_bytes, tier, rfp, me.bundle(), entries)
    for combo in itertools.product(*per_strand):
        kek, chk = _kek(T, list(combo), core.cipher)
        if ct_eq(chk, check):
            return _unwrap(core.cipher, kek, wrapped, T)
    raise AuthenticationError()


# ------------------------------------------------------------- local key section
def _argon2(passphrase: str, salt: bytes, params: tuple[int, int, int]) -> bytes:
    m, t, p = params
    if not all(lo <= v <= hi for v, lo, hi in zip(params, ARGON2_MIN, ARGON2_MAX)) or m < 8 * p:
        raise PolicyError("Argon2id parameters outside allowed bounds")
    if not 16 <= len(salt) <= 64:
        raise FormatError("bad Argon2id salt")
    try:
        return Argon2id(salt=salt, length=32, iterations=t, lanes=p, memory_cost=m).derive(
            passphrase.encode("utf-8"))
    except (ValueError, MemoryError) as e:
        raise FormatError("Argon2id could not run with these parameters") from e


def _custody_aad(core_bytes: bytes, cid: str, x: int) -> bytes:
    return lp(b"braid-v1 custody", core_bytes, cid.encode(), bytes([x]))


def _build_local(core: Core, core_bytes: bytes, dk: bytes, to: ToLocal) -> bytes:
    factors = 0
    w = Writer().u8(MODE_LOCAL)
    secrets: list[tuple[int, bytes]] = []
    params = Writer()
    if to.passphrase is not None:
        factors |= F_PASSPHRASE
    if to.device_secret is not None:
        if len(to.device_secret) < 32:
            raise ValueError("device secret must be at least 32 bytes")
        factors |= F_DEVICE
    if to.custodians:
        factors |= F_CUSTODY
    if not factors:
        raise ValueError("at least one protection factor is required")
    params.u8(factors)
    if factors & F_PASSPHRASE:
        salt = random_bytes(16)
        m, t, p = to.argon2
        params.blob(salt).u32(m).u32(t).u32(p)
        secrets.append((F_PASSPHRASE, _argon2(to.passphrase, salt, to.argon2)))
    if factors & F_DEVICE:
        secrets.append((F_DEVICE, to.device_secret))
    if factors & F_CUSTODY:
        ids = sorted(to.custodians)
        k = to.threshold or len(ids)
        if not (2 <= k <= len(ids)):
            raise ValueError("custody needs 2 <= threshold <= custodians")
        c = random_bytes(32)
        params.u8(k).u8(len(ids))
        for (x, share), cid in zip(shamir.split(c, k, len(ids)), ids):
            params.blob(cid.encode()).u8(x).blob(
                seal_simple(to.custodians[cid], share, _custody_aad(core_bytes, cid, x)))
        secrets.append((F_CUSTODY, c))
    pbytes = params.getvalue()
    T = sha512(b"braid-v1 local transcript", core_bytes, bytes([MODE_LOCAL]), pbytes)
    kek, check = _kek(T, secrets, core.cipher)
    return w.raw(pbytes).blob(check).blob(_wrap(core.cipher, kek, dk, T)).getvalue()


def _open_local(core: Core, core_bytes: bytes, r: Reader, as_: AsLocal, res: OpenResult) -> bytes:
    start = r._p
    factors = r.u8()
    if factors == 0 or factors & ~(F_PASSPHRASE | F_DEVICE | F_CUSTODY):
        raise FormatError("bad factor set")
    secrets: list[tuple[int, bytes]] = []
    pw_params = None
    if factors & F_PASSPHRASE:
        salt = r.blob(64)
        pw_params = (salt, (r.u32(), r.u32(), r.u32()))
    custody = None
    if factors & F_CUSTODY:
        k, n = r.u8(), r.u8()
        entries = [(r.text(256), r.u8(), r.blob(1024)) for _ in range(n)]
        if not (2 <= k <= n):
            raise FormatError("bad custody threshold")
        custody = (k, entries)
    pbytes = bytes(r._d[start:r._p])
    check = r.blob(64)
    wrapped = r.blob(256)
    r.expect_end()

    if pw_params:
        if as_.passphrase is None:
            raise AuthenticationError("passphrase required")
        secrets.append((F_PASSPHRASE, _argon2(as_.passphrase, *pw_params)))
    if factors & F_DEVICE:
        if as_.device_secret is None:
            raise AuthenticationError("device secret required")
        secrets.append((F_DEVICE, as_.device_secret))
    if custody:
        k, entries = custody
        shares = []
        for cid, x, blob in entries:
            key = (as_.custodians or {}).get(cid)
            if key is None:
                continue
            try:
                shares.append((x, open_simple(key, blob, _custody_aad(core_bytes, cid, x))))
            except AuthenticationError:
                continue
        if len(shares) < k:
            raise AuthenticationError(f"need {k} custodians, got {len(shares)}")
        secrets.append((F_CUSTODY, shamir.combine(shares[:k])))
    T = sha512(b"braid-v1 local transcript", core_bytes, bytes([MODE_LOCAL]), pbytes)
    kek, chk = _kek(T, secrets, core.cipher)
    if not ct_eq(chk, check):
        raise AuthenticationError()
    res.strands = [n for f, n in ((F_PASSPHRASE, "passphrase-argon2id"), (F_DEVICE, "device"),
                                  (F_CUSTODY, "split-custody")) if factors & f]
    return _unwrap(core.cipher, kek, wrapped, T)


# ------------------------------------------------------------------- streaming
def _read_exact(src: BinaryIO, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = src.read(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return bytes(buf)


def _nonce(final: int, counter: int) -> bytes:
    return bytes([final, 0, 0, 0]) + struct.pack(">Q", counter)


def _read_header(src: BinaryIO) -> tuple[bytes, Core, bytes]:
    if _read_exact(src, 4) != MAGIC:
        raise FormatError("not a Braid object")
    out = []
    for cap in (MAX_CORE, MAX_KEYSEC):
        hdr = _read_exact(src, 4)
        if len(hdr) != 4:
            raise FormatError("truncated header")
        n = struct.unpack(">I", hdr)[0]
        if n > cap:
            raise FormatError("header field too large")
        body = _read_exact(src, n)
        if len(body) != n:
            raise FormatError("truncated header")
        out.append(body)
    core_bytes, keysec = out
    return core_bytes, Core.decode(core_bytes), keysec


def _object_hasher(core_bytes: bytes):
    h = hashlib.sha512()
    h.update(lp(b"braid-v1 object", MAGIC, core_bytes))
    return h


def _encrypt_records(src: BinaryIO, dst: BinaryIO, core: Core, core_bytes: bytes, dk: bytes,
                     hasher) -> None:
    key = _data_key(dk, core_bytes, core.cipher)
    aad = sha512(b"braid-v1 chunk", core_bytes)
    counter = 0
    buf = _read_exact(src, core.chunk_size)
    while True:
        nxt = _read_exact(src, core.chunk_size) if len(buf) == core.chunk_size else b""
        final = 1 if not nxt else 0
        ct = aead_encrypt(core.cipher, key, _nonce(final, counter), buf, aad)
        rec = struct.pack(">BI", final, len(ct)) + ct
        hasher.update(rec)
        dst.write(rec)
        if final:
            return
        buf, counter = nxt, counter + 1


def _decrypt_records(src: BinaryIO, dst: BinaryIO, core: Core, core_bytes: bytes, dk: bytes,
                     hasher) -> None:
    key = _data_key(dk, core_bytes, core.cipher)
    aad = sha512(b"braid-v1 chunk", core_bytes)
    tag = TAG_OVERHEAD[core.cipher]
    counter = 0
    while True:
        hdr = _read_exact(src, 5)
        if len(hdr) != 5:
            raise AuthenticationError("truncated: final chunk missing")
        final, n = struct.unpack(">BI", hdr)
        if final not in (0, 1) or not (tag <= n <= core.chunk_size + tag):
            raise FormatError("bad record")
        ct = _read_exact(src, n)
        if len(ct) != n:
            raise AuthenticationError("truncated record")
        pt = aead_decrypt(core.cipher, key, _nonce(final, counter), ct, aad)
        if not final and len(pt) != core.chunk_size:
            raise FormatError("short non-final chunk")
        hasher.update(hdr + ct)
        dst.write(pt)
        if final:
            return
        counter += 1


def _finish(src: BinaryIO, core: Core, hasher, sender: PublicBundle | None, policy: Policy,
            res: OpenResult, min_signature: str = MODE_FAST) -> None:
    if core.flags & FLAG_SIGNED:
        hdr = _read_exact(src, 4)
        if len(hdr) != 4:
            raise SignatureError("signature missing")
        n = struct.unpack(">I", hdr)[0]
        if n > MAX_SIG:
            raise FormatError("signature too large")
        sig = _read_exact(src, n)
        if len(sig) != n:
            raise SignatureError("signature truncated")
        res.signed = True
        res.sender_fingerprint = core.sender_fp.hex()
        try:
            res.signature_mode = signature_mode(sig)
        except SignatureError:
            res.signature_mode = None
        if sender is not None:
            sender.verify(policy)
            if not ct_eq(sender.fingerprint, core.sender_fp):
                raise SignatureError("object was signed by a different identity")
            res.signature_mode = sender.verify_key().verify(
                hasher.digest(), sig, OBJECT_CONTEXT, policy.required_sig_algs(),
                fast_allowed=policy.fast_signatures_allowed(), min_mode=min_signature)
            res.sender_verified = True
    elif sender is not None:
        raise SignatureError("expected a signed object, got an unsigned one")
    if src.read(1):
        raise FormatError("trailing data after object")


# --------------------------------------------------------------------- public API
def _target_tier(to: ToRecipient | ToLocal, cipher_tier: str | None) -> str:
    if isinstance(to, ToRecipient):
        policy = to.policy or Policy.bootstrap()
        base = tier_max(cipher_tier, to.tier or to.bundle.tier, to.bundle.tier, policy.min_tier())
        have_relay = bool(to.bundle.relay and to.network and to.sender and to.sender.relay)
        return _choose_strands(base, policy, have_relay)[0]
    return cipher_tier or "high"


def _build_keysec(core: Core, core_bytes: bytes, dk: bytes, targets: list) -> bytes:
    subs = [(_build_public(core, core_bytes, dk, t) if isinstance(t, ToRecipient)
             else _build_local(core, core_bytes, dk, t)) for t in targets]
    if len(subs) == 1:
        return subs[0]
    w = Writer().u8(MODE_MULTI).u8(len(subs))
    for s in subs:
        w.blob(s)
    return w.getvalue()


def seal_stream(src: BinaryIO, dst: BinaryIO, to, *,
                sign_as: Identity | None = None, cipher_tier: str | None = None,
                chunk_size: int = DEFAULT_CHUNK, signing: str = MODE_NORMAL) -> str | None:
    """`to` is one ToRecipient/ToLocal or a list of them (multi-recipient: every
    target wraps the same data key; the strongest target's cipher is used).

    signing: "normal" (ECDSA + ML-DSA + SLH-DSA, ~35 KB) or "fast" (ECDSA +
    ML-DSA, ~4.8 KB). Fast escalates to normal if any target's policy forbids
    it. Returns the signature mode used, or None if unsigned."""
    if not (MIN_CHUNK <= chunk_size <= MAX_CHUNK):
        raise ValueError("chunk size out of range")
    targets = list(to) if isinstance(to, (list, tuple)) else [to]
    if not (1 <= len(targets) <= MAX_RECIPIENTS):
        raise ValueError(f"between 1 and {MAX_RECIPIENTS} recipients")
    if sum(isinstance(t, ToLocal) for t in targets) > 1:
        raise ValueError("at most one passphrase/local target per object")
    check_mode(signing)
    if signing == MODE_FAST and not all(
            (getattr(t, "policy", None) or Policy.bootstrap()).fast_signatures_allowed()
            for t in targets):
        signing = MODE_NORMAL
    tier = tier_max(*[_target_tier(t, cipher_tier) for t in targets])
    dk, oid = random_bytes(32), random_bytes(32)
    core = Core(cipher=TIER_CIPHER[tier], chunk_size=chunk_size, object_id=oid,
                flags=FLAG_SIGNED if sign_as else 0,
                sender_fp=sign_as.bundle().fingerprint if sign_as else b"",
                dk_commit=dk_commitment(dk, oid))
    core_bytes = core.encode()
    keysec = _build_keysec(core, core_bytes, dk, targets)
    dst.write(MAGIC + Writer().blob(core_bytes).blob(keysec).getvalue())
    hasher = _object_hasher(core_bytes)
    _encrypt_records(src, dst, core, core_bytes, dk, hasher)
    if sign_as:
        dst.write(Writer().blob(sign_as.sig_key.sign(hasher.digest(), OBJECT_CONTEXT,
                                                     signing)).getvalue())
        return signing
    return None


def _parse_multi(r: Reader) -> list[bytes]:
    n = r.u8()
    subs = [r.blob(MAX_KEYSEC) for _ in range(n)]
    r.expect_end()
    if not (2 <= n <= MAX_RECIPIENTS) or any(not s or s[0] not in (MODE_PUBLIC, MODE_LOCAL)
                                             for s in subs):
        raise FormatError("bad multi-recipient section")
    if sum(s[0] == MODE_LOCAL for s in subs) > 1:
        # Each local entry costs a full Argon2id run per guess: refuse amplification.
        raise FormatError("at most one passphrase/local entry per object")
    return subs


def _recover_dk(core: Core, core_bytes: bytes, keysec: bytes, as_, res: OpenResult,
                nested: bool = False) -> bytes:
    r = Reader(keysec)
    mode = r.u8()
    if mode == MODE_MULTI and not nested:
        subs = _parse_multi(r)
        if isinstance(as_, AsRecipient):
            mine = as_.identity.bundle().fingerprint
            cands = []
            for s in subs:
                if s[0] == MODE_PUBLIC:
                    sr = Reader(s[1:])
                    sr.u8()
                    if ct_eq(sr.blob(64), mine):
                        cands.append(s)
        else:
            cands = [s for s in subs if s[0] == MODE_LOCAL]
        if not cands:
            raise AuthenticationError("object is not addressed to these credentials")
        err: BraidError = AuthenticationError()
        for s in cands:
            try:
                dk = _recover_dk(core, core_bytes, s, as_, res, nested=True)
                _check_dk(core, dk)      # an injected entry with another key is a miss
                res.recipients = len(subs)
                return dk
            except PolicyError:
                raise            # a downgraded entry addressed to us is an attack, not a miss
            except BraidError as e:
                err = e
        raise err
    if mode == MODE_PUBLIC:
        if not isinstance(as_, AsRecipient):
            raise AuthenticationError("object is sealed to a recipient identity")
        res.mode = "public"
        return _open_public(core, core_bytes, r, as_, res)
    if mode == MODE_LOCAL:
        if not isinstance(as_, AsLocal):
            raise AuthenticationError("object is locally locked")
        res.mode = "local"
        return _open_local(core, core_bytes, r, as_, res)
    raise FormatError("unknown mode")


def open_stream(src: BinaryIO, dst: BinaryIO, as_: AsRecipient | AsLocal, *,
                sender: PublicBundle | None = None, policy: Policy | None = None,
                min_signature: str = MODE_FAST) -> OpenResult:
    """Streams plaintext to dst as each chunk authenticates. If this raises,
    the caller MUST discard everything written to dst.
    min_signature="normal" refuses fast-mode signatures from `sender`."""
    policy = policy or getattr(as_, "policy", None) or Policy.bootstrap()
    core_bytes, core, keysec = _read_header(src)
    _check_legacy(core, keysec)
    res = OpenResult(mode="", cipher=CIPHER_NAMES[core.cipher])
    dk = _recover_dk(core, core_bytes, keysec, as_, res)
    _check_dk(core, dk)
    hasher = _object_hasher(core_bytes)
    _decrypt_records(src, dst, core, core_bytes, dk, hasher)
    _finish(src, core, hasher, sender, policy, res, check_mode(min_signature))
    return res


def rewrap(blob: bytes, old: AsRecipient | AsLocal, new: ToRecipient | ToLocal) -> bytes:
    """Replace only the key section. Data chunks and any signature are copied verbatim."""
    src = io.BytesIO(blob)
    core_bytes, core, keysec = _read_header(src)
    _check_legacy(core, keysec)
    res = OpenResult(mode="", cipher=CIPHER_NAMES[core.cipher])
    dk = _recover_dk(core, core_bytes, keysec, old, res)
    _check_dk(core, dk)
    rest = src.read()
    # Verify the data before vouching for it under the new protection.
    _decrypt_records(io.BytesIO(rest), io.BytesIO(), core, core_bytes, dk, _object_hasher(core_bytes))
    targets = list(new) if isinstance(new, (list, tuple)) else [new]
    if core.version < 2 and (len(targets) != 1 or not isinstance(targets[0], ToLocal)):
        raise FormatError("re-encrypt this legacy object instead of rewrapping it to others")
    new_keysec = _build_keysec(core, core_bytes, dk, targets)
    return MAGIC + Writer().blob(core_bytes).blob(new_keysec).getvalue() + rest


def inspect(blob: bytes) -> dict:
    core_bytes, core, keysec = _read_header(io.BytesIO(blob))
    info = {"version": core.version, "cipher": CIPHER_NAMES[core.cipher], "chunk_size": core.chunk_size,
            "signed": bool(core.flags & FLAG_SIGNED), "object_id": core.object_id.hex()}
    if core.flags & FLAG_SIGNED:
        info["sender_fingerprint"] = core.sender_fp.hex()
    r = Reader(keysec)
    if keysec[:1] == bytes([MODE_MULTI]):
        r.u8()
        info["mode"] = "multi"
        info["recipients"] = [_inspect_keysec(s) for s in _parse_multi(r)]
        return info
    info.update(_inspect_keysec(keysec))
    return info


def _inspect_keysec(keysec: bytes) -> dict:
    info: dict = {}
    r = Reader(keysec)
    mode = r.u8()
    if mode == MODE_PUBLIC:
        info["mode"] = "public"
        info["tier"] = TIER_BY_ID.get(r.u8(), "?")
        info["recipient_fingerprint"] = r.blob(64).hex()
        info["strands"] = []
        for _ in range(r.u8()):
            sid = r.u8()
            ct = r.blob(256 * 1024)
            info["strands"].append({"strand": STRAND_NAMES.get(sid, "?"), "ciphertext_bytes": len(ct)})
    elif mode == MODE_LOCAL:
        f = r.u8()
        info["mode"] = "local"
        info["factors"] = [n for b, n in ((F_PASSPHRASE, "passphrase-argon2id"), (F_DEVICE, "device"),
                                          (F_CUSTODY, "split-custody")) if f & b]
    return info


# ------------------------------------------------------------- byte conveniences
def seal(data: bytes, to: ToRecipient | ToLocal, **kw) -> bytes:
    out = io.BytesIO()
    seal_stream(io.BytesIO(data), out, to, **kw)
    return out.getvalue()


def open_(blob: bytes, as_: AsRecipient | AsLocal, **kw) -> tuple[bytes, OpenResult]:
    out = io.BytesIO()
    res = open_stream(io.BytesIO(blob), out, as_, **kw)
    return out.getvalue(), res


def lock(data: bytes, passphrase: str | None = None, device_secret: bytes | None = None,
         custodians: dict[str, bytes] | None = None, threshold: int | None = None,
         cipher_tier: str = "high", argon2: tuple[int, int, int] = ARGON2_DEFAULT,
         **kw) -> bytes:
    return seal(data, ToLocal(passphrase, device_secret, custodians, threshold, argon2),
                cipher_tier=cipher_tier, **kw)


def unlock(blob: bytes, passphrase: str | None = None, device_secret: bytes | None = None,
           custodians: dict[str, bytes] | None = None) -> bytes:
    return open_(blob, AsLocal(passphrase, device_secret, custodians))[0]
