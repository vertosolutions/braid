"""High-level SDK: two calls, encrypt and decrypt, for any kind of information.

    from braid.sdk import Braid
    b = Braid.open()                         # keystore in ~/.braid (or BRAID_HOME)
    b.unlock("my passphrase")                # or b.create_identity("alice", "my passphrase")
    b.add_contact("bob", bob_bundle_bytes, fingerprint="<read to you by bob>")
    msg = b.encrypt_text("hi bob", to=["bob"])           # ASCII-armored, paste anywhere
    out = b.decrypt(msg)                                  # -> Decrypted(kind="text", text=...)
    b.encrypt_file("report.pdf", "report.pdf.brd", to=["bob"])
    b.decrypt_file("report.pdf.brd", "inbox/")

Payload kinds (carried *inside* the encryption, so names and types stay private):
    text   UTF-8 text           json   any JSON value
    file   bytes + file name    bytes  raw bytes
"""
from __future__ import annotations

import base64
import binascii
import io
import mimetypes
import os
import re
import threading
import time
from dataclasses import dataclass, field
from typing import BinaryIO

from . import container as C
from .encoding import Reader, Writer, canonical_json, safe_json_loads
from .errors import AuthenticationError, BraidError, FormatError, PolicyError
from .fsutil import discard, open_temp, private_dir, write_private
from .identity import Identity, PublicBundle
from .policy import TIER_ORDER, Policy
from .primitives import ct_eq, hkdf_expand, hkdf_extract, sha512

PAYLOAD_MAGIC = b"BRP1"
KINDS = ("text", "json", "file", "bytes")
ARMOR_BEGIN = "-----BEGIN BRAID MESSAGE-----"
ARMOR_END = "-----END BRAID MESSAGE-----"
MAX_ARMOR = 64 * 1024 * 1024
NAME_RE = re.compile(r"^[A-Za-z0-9 ._@+\-]{1,64}$")
MIME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}$")
_RESERVED = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
             *(f"COM{i}" for i in "0123456789¹²³"), *(f"LPT{i}" for i in "0123456789¹²³")}


# ------------------------------------------------------------------- payloads
def _meta(kind: str, name: str | None, mime: str | None) -> bytes:
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {KINDS}")
    m = {"kind": kind}
    if name:
        m["name"] = safe_filename(name)
    if mime and MIME_RE.match(mime):
        m["mime"] = mime
    return PAYLOAD_MAGIC + Writer().blob(canonical_json(m)).getvalue()


def safe_filename(name: str) -> str:
    """Strip any path and control characters: a received file name must never
    be able to write outside the chosen folder."""
    name = name.replace("\\", "/").split("/")[-1]
    # isprintable() also drops Unicode format characters such as U+202E (right-to-
    # left override), which would let "invoice\u202efdp.exe" display as "invoiceexe.pdf".
    name = "".join(ch for ch in name if ch.isprintable() and ch not in '<>:"|?*').strip(" .")
    if name.split(".")[0].rstrip(" ").upper() in _RESERVED:
        name = "_" + name
    return name[:200] or "file"


def _clean_meta(m) -> dict:
    """Metadata arrives from the sender: keep only well-formed fields."""
    if not isinstance(m, dict) or m.get("kind") not in KINDS:
        raise FormatError("bad payload header")
    out = {"kind": m["kind"]}
    if isinstance(m.get("name"), str) and m["name"]:
        out["name"] = safe_filename(m["name"])
    if isinstance(m.get("mime"), str) and MIME_RE.match(m["mime"]):
        out["mime"] = m["mime"]
    return out


class _Prefixed(io.RawIOBase):
    """A stream that yields `prefix` and then the contents of `body`."""

    def __init__(self, prefix: bytes, body: BinaryIO):
        self._prefix = prefix
        self._body = body

    def readable(self) -> bool:
        return True

    def read(self, n: int = -1) -> bytes:
        if self._prefix:
            if n < 0:
                out, self._prefix = self._prefix + self._body.read(), b""
                return out
            out, self._prefix = self._prefix[:n], self._prefix[n:]
            if len(out) < n:
                out += self._body.read(n - len(out))
            return out
        return self._body.read(n)


class _PayloadSink:
    """Receives decrypted plaintext; parses the payload header, then streams the
    body either to memory or to a file chosen once the name is known."""

    def __init__(self, open_target=None):
        self._buf = bytearray()
        self.meta: dict | None = None
        self._open_target = open_target
        self.file: BinaryIO | None = None
        self.body = io.BytesIO() if open_target is None else None
        self.size = 0

    def write(self, data: bytes) -> int:
        if self.meta is None:
            self._buf += data
            if len(self._buf) >= 4 and self._buf[:4] != PAYLOAD_MAGIC:
                self.meta = {"kind": "bytes"}         # plain Braid object without SDK framing
                data, self._buf = bytes(self._buf), bytearray()
            elif len(self._buf) >= 8:
                n = int.from_bytes(self._buf[4:8], "big")
                if n > 4096:
                    raise FormatError("payload header too large")
                if len(self._buf) < 8 + n:
                    return len(data)
                self.meta = _clean_meta(safe_json_loads(bytes(self._buf[8:8 + n])))
                data, self._buf = bytes(self._buf[8 + n:]), bytearray()
            else:
                return len(data)
            if self._open_target is not None:
                self.file = self._open_target(self.meta)
        out = self.file if self.file is not None else self.body
        out.write(data)
        self.size += len(data)
        return len(data)

    def finish(self) -> None:
        if self.meta is None:          # fewer than 8 bytes total: unframed tiny object
            data, self._buf = bytes(self._buf), bytearray()
            self.meta = {"kind": "bytes"}
            if self._open_target is not None:
                self.file = self._open_target(self.meta)
            (self.file or self.body).write(data)
            self.size += len(data)


# ---------------------------------------------------------------------- armor
def armor(blob: bytes) -> str:
    b = base64.b64encode(blob).decode("ascii")
    lines = [b[i:i + 64] for i in range(0, len(b), 64)]
    return "\n".join([ARMOR_BEGIN, *lines, ARMOR_END]) + "\n"


def dearmor(text: str) -> bytes:
    if len(text) > MAX_ARMOR:
        raise FormatError("armored message too large")
    s, e = text.find(ARMOR_BEGIN), text.find(ARMOR_END)
    if s < 0 or e < s:
        raise FormatError("no Braid message found in the text")
    body = re.sub(r"\s+", "", text[s + len(ARMOR_BEGIN):e])
    try:
        return base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError) as ex:
        raise FormatError("armored message is corrupted") from ex


def to_blob(data: bytes | str) -> bytes:
    if isinstance(data, str):
        return dearmor(data)
    if data[:4] != C.MAGIC and ARMOR_BEGIN.encode() in data[:200]:
        return dearmor(data.decode("ascii", "replace"))
    return data


# ------------------------------------------------------------------- keystore
@dataclass
class Contact:
    name: str
    bundle: PublicBundle
    added: int

    @property
    def fingerprint(self) -> str:
        return self.bundle.fingerprint.hex()

    def to_dict(self) -> dict:
        return {"name": self.name, "fingerprint": self.fingerprint, "tier": self.bundle.tier,
                "added": self.added, "bundle_name": self.bundle.name}


def format_fingerprint(fp: str) -> str:
    """Group a fingerprint for reading aloud: 'a1b2 c3d4 ...'."""
    return " ".join(fp[i:i + 4] for i in range(0, len(fp), 4))


def _norm_fp(fp: str) -> str:
    return re.sub(r"[^0-9a-f]", "", fp.lower())


class Keystore:
    """On-disk layout (BRAID_HOME, default ~/.braid):
        identity.id     your private keys, sealed with your passphrase (Argon2id)
        identity.bundle your public bundle (share this)
        contacts.brd    contacts + pinned fingerprints, sealed with a key derived
                        from your identity (so nobody can quietly swap a contact's key)
    """

    def __init__(self, path: str | None = None):
        self.path = path or os.environ.get("BRAID_HOME") or os.path.join(os.path.expanduser("~"), ".braid")

    def _p(self, name: str) -> str:
        return os.path.join(self.path, name)

    def exists(self) -> bool:
        return os.path.exists(self._p("identity.id"))

    def _write(self, name: str, data: bytes) -> None:
        private_dir(self.path)
        write_private(self._p(name), data)

    @staticmethod
    def _store_key(identity: Identity) -> bytes:
        return hkdf_expand(hkdf_extract(b"braid-v1 keystore", sha512(identity.to_bytes())),
                           b"contacts", 32)

    def create(self, name: str, passphrase: str, tier: str = "high") -> Identity:
        if self.exists():
            raise BraidError("an identity already exists in this keystore")
        if len(passphrase) < 8:
            raise PolicyError("passphrase must be at least 8 characters")
        ident = Identity.generate(name, tier)
        self._write("identity.id", C.lock(ident.to_bytes(), passphrase=passphrase))
        self._write("identity.bundle", ident.bundle().to_bytes())
        self.save_contacts(ident, {})
        return ident

    def load(self, passphrase: str) -> Identity:
        if not self.exists():
            raise BraidError("no identity in this keystore yet")
        with open(self._p("identity.id"), "rb") as f:
            blob = f.read()
        ident = Identity.from_bytes(C.unlock(blob, passphrase=passphrase))
        if C.inspect(blob).get("version", 1) < C.VERSION:     # upgrade an old-format file
            self._write("identity.id", C.lock(ident.to_bytes(), passphrase=passphrase))
        return ident

    def change_passphrase(self, old: str, new: str) -> None:
        if len(new) < 8:
            raise PolicyError("passphrase must be at least 8 characters")
        with open(self._p("identity.id"), "rb") as f:
            blob = f.read()
        self._write("identity.id", C.rewrap(blob, C.AsLocal(old), C.ToLocal(new)))

    def load_contacts(self, ident: Identity) -> dict[str, Contact]:
        if not os.path.exists(self._p("contacts.brd")):
            return {}
        with open(self._p("contacts.brd"), "rb") as f:
            blob = f.read()
        raw = C.unlock(blob, device_secret=self._store_key(ident))
        out = {}
        for c in safe_json_loads(raw):
            out[c["name"]] = Contact(c["name"], PublicBundle.from_bytes(c["bundle"].encode()), c["added"])
        if C.inspect(blob).get("version", 1) < C.VERSION:
            self.save_contacts(ident, out)
        return out

    def save_contacts(self, ident: Identity, contacts: dict[str, Contact]) -> None:
        doc = [{"name": c.name, "added": c.added, "bundle": c.bundle.to_bytes().decode()}
               for c in contacts.values()]
        self._write("contacts.brd", C.lock(canonical_json(doc), device_secret=self._store_key(ident)))


# ------------------------------------------------------------------------ SDK
@dataclass
class Decrypted:
    kind: str
    data: bytes | None = None
    name: str | None = None
    mime: str | None = None
    size: int = 0
    path: str | None = None
    sender: str | None = None             # contact name, "me", or None if unknown/unsigned
    sender_fingerprint: str | None = None
    verified: bool = False
    signed: bool = False
    mode: str | None = None               # signature mode: "normal" or "fast" (None if unsigned)
    opened_with: str = ""                 # "identity" or "passphrase"
    tier: str | None = None
    strands: list[str] = field(default_factory=list)
    cipher: str = ""
    recipients: int = 1
    warnings: list[str] = field(default_factory=list)

    @property
    def text(self) -> str:
        return (self.data or b"").decode("utf-8")

    @property
    def json(self):
        return safe_json_loads(self.data or b"null")

    def info(self) -> dict:
        d = {k: v for k, v in self.__dict__.items() if k != "data"}
        return d


def _check_mode(mode: str) -> str:
    if mode not in MODES:
        raise BraidError("mode must be 'normal' or 'fast'")
    return mode


class LockedError(BraidError):
    """The SDK's identity is locked; call unlock() first."""


MODES = ("normal", "fast")


class Braid:
    """High-level API.

    Modes (how messages are signed; encryption strength is the same in both):
      normal  ECDSA P-384 + ML-DSA-87 + SLH-DSA. ~35 KB signature, ~1 s to sign.
              Stays unforgeable even if elliptic curves AND lattices break.
      fast    ECDSA P-384 + ML-DSA-87. ~4.8 KB signature, a few milliseconds.
              Classical + post-quantum, without the hash-based safety net.
    Pick per call with mode=..., or set default_mode. Set require_normal=True
    to refuse fast-signed messages when decrypting.
    """

    def __init__(self, keystore: Keystore | None = None, policy: Policy | None = None,
                 default_mode: str = "normal", require_normal: bool = False):
        self.keystore = keystore
        self.policy = policy or Policy.bootstrap()
        self.default_mode = _check_mode(default_mode)
        self.require_normal = require_normal
        self._identity: Identity | None = None
        self._contacts: dict[str, Contact] = {}
        self._lock = threading.RLock()

    # ---- construction
    @classmethod
    def open(cls, path: str | None = None, policy: Policy | None = None, **kw) -> "Braid":
        return cls(Keystore(path), policy, **kw)

    @classmethod
    def from_identity(cls, identity: Identity, policy: Policy | None = None, **kw) -> "Braid":
        """In-memory SDK for services that manage their own key storage."""
        b = cls(None, policy, **kw)
        b._identity = identity
        return b

    # ---- identity lifecycle
    @property
    def has_identity(self) -> bool:
        return self._identity is not None or bool(self.keystore and self.keystore.exists())

    @property
    def unlocked(self) -> bool:
        return self._identity is not None

    def create_identity(self, name: str, passphrase: str, tier: str = "high") -> dict:
        if not NAME_RE.match(name or ""):
            raise PolicyError("name: 1-64 letters, digits, spaces or ._@+-")
        if tier not in TIER_ORDER[:2]:
            raise PolicyError("tier must be 'standard' or 'high' (maximum needs relays)")
        with self._lock:
            self._identity = self.keystore.create(name, passphrase, tier)
            self._contacts = {}
        return self.identity_info()

    def unlock(self, passphrase: str) -> dict:
        with self._lock:
            ident = self.keystore.load(passphrase)
            self._contacts = self.keystore.load_contacts(ident)
            self._identity = ident
        return self.identity_info()

    def lock(self) -> None:
        with self._lock:
            self._identity = None
            self._contacts = {}

    def change_passphrase(self, old: str, new: str) -> None:
        with self._lock:
            self.keystore.change_passphrase(old, new)

    def _me(self) -> Identity:
        if self._identity is None:
            raise LockedError("identity is locked")
        return self._identity

    def identity_info(self) -> dict:
        me = self._me()
        fp = me.bundle().fingerprint.hex()
        return {"name": me.name, "tier": me.tier, "fingerprint": fp,
                "fingerprint_display": format_fingerprint(fp)}

    def my_bundle(self) -> bytes:
        return self._me().bundle().to_bytes()

    # ---- contacts
    def contacts(self) -> list[dict]:
        self._me()
        return sorted((c.to_dict() for c in self._contacts.values()), key=lambda d: d["name"].lower())

    def add_contact(self, name: str, bundle: bytes | str, fingerprint: str) -> dict:
        """Fingerprint is required: compare it with the contact over a channel you
        trust (in person, a call). This is what stops a man-in-the-middle."""
        if not NAME_RE.match(name or ""):
            raise PolicyError("contact name: 1-64 letters, digits, spaces or ._@+-")
        b = PublicBundle.from_bytes(bundle.encode() if isinstance(bundle, str) else bundle)
        b.verify(self.policy)
        if not ct_eq(b.fingerprint.hex().encode(), _norm_fp(fingerprint).encode()):
            raise PolicyError("fingerprint does not match this bundle: do not trust it")
        with self._lock:
            me = self._me()
            if b.fingerprint == me.bundle().fingerprint:
                raise PolicyError("that is your own bundle")
            for c in self._contacts.values():
                if c.bundle.fingerprint == b.fingerprint and c.name != name:
                    raise PolicyError(f"this key is already saved as '{c.name}'")
            contacts = dict(self._contacts)
            contacts[name] = Contact(name, b, int(time.time()))
            if self.keystore:
                self.keystore.save_contacts(me, contacts)
            self._contacts = contacts
        return contacts[name].to_dict()

    def remove_contact(self, name: str) -> None:
        with self._lock:
            me = self._me()
            if name not in self._contacts:
                raise BraidError(f"no contact named '{name}'")
            contacts = {k: v for k, v in self._contacts.items() if k != name}
            if self.keystore:
                self.keystore.save_contacts(me, contacts)
            self._contacts = contacts

    # ---- encryption
    def _targets(self, to, include_self: bool, passphrase: str | None) -> list:
        me = self._me() if (to or include_self) else None
        targets: list = []
        for name in to or []:
            c = self._contacts.get(name)
            if c is None:
                raise BraidError(f"unknown contact '{name}'")
            targets.append(C.ToRecipient(c.bundle, policy=self.policy,
                                         expected_fingerprint=c.bundle.fingerprint))
        if include_self:
            targets.append(C.ToRecipient(me.bundle(), policy=self.policy,
                                         expected_fingerprint=me.bundle().fingerprint))
        if passphrase is not None:
            if len(passphrase) < 8:
                raise PolicyError("passphrase must be at least 8 characters")
            targets.append(C.ToLocal(passphrase=passphrase))
        if not targets:
            raise BraidError("choose at least one recipient, yourself, or a passphrase")
        return targets

    def encrypt_stream(self, src: BinaryIO, dst: BinaryIO, *, kind: str = "bytes",
                       name: str | None = None, mime: str | None = None, to=None,
                       include_self: bool = True, passphrase: str | None = None,
                       sign: bool = True, tier: str | None = None,
                       mode: str | None = None) -> str | None:
        """Returns the signature mode actually used (fast can be raised to
        normal by policy), or None if unsigned."""
        mode = _check_mode(mode or self.default_mode)
        targets = self._targets(to, include_self, passphrase)
        signer = self._me() if sign else None
        return C.seal_stream(_Prefixed(_meta(kind, name, mime), src), dst, targets,
                             sign_as=signer, cipher_tier=tier, signing=mode)

    def encrypt(self, data: bytes | str, *, kind: str | None = None, armor_output: bool = False,
                **kw) -> bytes | str:
        if isinstance(data, str):
            kind, data = kind or "text", data.encode("utf-8")
        out = io.BytesIO()
        self.encrypt_stream(io.BytesIO(data), out, kind=kind or "bytes", **kw)
        return armor(out.getvalue()) if armor_output else out.getvalue()

    def encrypt_text(self, text: str, **kw) -> str:
        return self.encrypt(text, kind="text", armor_output=True, **kw)

    def encrypt_json(self, value, armor_output: bool = True, **kw) -> bytes | str:
        return self.encrypt(canonical_json(value), kind="json", armor_output=armor_output, **kw)

    def encrypt_file(self, in_path: str, out_path: str | None = None, **kw) -> str:
        out_path = out_path or in_path + ".brd"
        name = os.path.basename(in_path)
        dst, tmp = open_temp(out_path)
        try:
            with open(in_path, "rb") as src, dst:
                self.encrypt_stream(src, dst, kind="file", name=name,
                                    mime=mimetypes.guess_type(name)[0], **kw)
            os.replace(tmp, out_path)
        except BaseException:
            discard(tmp)
            raise
        return out_path

    # ---- decryption
    def _sender_bundle(self, fp_hex: str | None):
        if not fp_hex or self._identity is None:
            return None, None
        if fp_hex == self._identity.bundle().fingerprint.hex():
            return self._identity.bundle(), "me"
        for c in self._contacts.values():
            if c.fingerprint == fp_hex:
                return c.bundle, c.name
        return None, None

    def _credentials(self, info: dict, passphrase: str | None) -> list[tuple[str, object]]:
        modes = ([r["mode"] for r in info["recipients"]] if info.get("mode") == "multi"
                 else [info.get("mode")])
        creds = []
        if "public" in modes and self._identity is not None:
            creds.append(("identity", C.AsRecipient(self._identity, policy=self.policy)))
        if "local" in modes and passphrase is not None:
            creds.append(("passphrase", C.AsLocal(passphrase=passphrase)))
        if not creds:
            if "public" in modes and self._identity is None:
                raise LockedError("unlock your identity to open this")
            if "local" in modes:
                raise AuthenticationError("this message needs a passphrase")
            raise AuthenticationError("you cannot open this message")
        return creds

    def decrypt_stream(self, src: BinaryIO, *, passphrase: str | None = None,
                       open_target=None) -> tuple[Decrypted, _PayloadSink]:
        """src must be seekable (it is read once per credential attempted)."""
        start = src.tell()
        head = src.read(C.MAX_CORE + C.MAX_KEYSEC + 16)
        info = C.inspect(head)
        bundle, sender_name = self._sender_bundle(info.get("sender_fingerprint"))
        err: BraidError = AuthenticationError()
        for label, cred in self._credentials(info, passphrase):
            src.seek(start)
            sink = _PayloadSink(open_target)
            try:
                res = C.open_stream(src, sink, cred, sender=bundle, policy=self.policy,
                                    min_signature="normal" if self.require_normal else "fast")
            except (AuthenticationError, LockedError) as e:
                err = e
                sink_close(sink)
                continue
            except BaseException:
                sink_close(sink)
                raise
            sink.finish()
            m = sink.meta or {"kind": "bytes"}
            d = Decrypted(kind=m["kind"], name=m.get("name"), mime=m.get("mime"), size=sink.size,
                          sender=sender_name if res.sender_verified else None,
                          sender_fingerprint=res.sender_fingerprint, verified=res.sender_verified,
                          signed=res.signed, mode=res.signature_mode if res.signed else None,
                          opened_with=label, tier=res.tier,
                          strands=res.strands, cipher=res.cipher, recipients=res.recipients,
                          warnings=list(res.warnings))
            if res.signed and not res.sender_verified:
                d.warnings.append("signed by a key that is not in your contacts: sender unverified")
            if not res.signed:
                d.warnings.append("not signed: the sender is unknown and could be anyone")
            return d, sink
        raise err

    def decrypt(self, data: bytes | str, passphrase: str | None = None) -> Decrypted:
        d, sink = self.decrypt_stream(io.BytesIO(to_blob(data)), passphrase=passphrase)
        d.data = sink.body.getvalue()
        if d.kind == "text":
            d.data.decode("utf-8")   # validate
        return d

    def decrypt_file(self, in_path: str, out: str, passphrase: str | None = None) -> Decrypted:
        """`out` may be a folder (the original, sanitised file name is used) or a file path.
        Plaintext is written to a temporary file and renamed only after the whole
        object, including its signature, has been verified."""
        state: dict = {}

        def open_target(meta):
            if os.path.isdir(out):
                base = safe_filename(meta.get("name") or os.path.basename(in_path).removesuffix(".brd")
                                     or "decrypted")
                path = _unique(os.path.join(out, base))
            else:
                path = out
            state["path"] = path
            state["f"], state["tmp"] = open_temp(path)
            return state["f"]

        with open(in_path, "rb") as src:
            try:
                d, _ = self.decrypt_stream(src, passphrase=passphrase, open_target=open_target)
            except BaseException:
                if "f" in state:
                    state["f"].close()
                    discard(state["tmp"])
                raise
        state["f"].close()
        if os.path.isdir(out):              # never overwrite a file that appeared meanwhile
            state["path"] = _unique(state["path"])
        os.replace(state["tmp"], state["path"])
        d.path = state["path"]
        return d


def sink_close(sink: _PayloadSink) -> None:
    f = sink.file
    if f is not None and not f.closed:
        name = getattr(f, "name", None)
        f.close()
        if isinstance(name, str) and os.path.exists(name):
            os.remove(name)


def _unique(path: str) -> str:
    if not os.path.exists(path):
        return path
    root, ext = os.path.splitext(path)
    i = 1
    while os.path.exists(f"{root} ({i}){ext}"):
        i += 1
    return f"{root} ({i}){ext}"
