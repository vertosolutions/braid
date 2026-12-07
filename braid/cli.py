"""Command line: local file locking and recipient sealing.

    braid identity new NAME [--tier high] --out NAME.id      (also writes NAME.bundle)
    braid fingerprint FILE.bundle
    braid seal --to BUNDLE [--pin HEX] [--sign-as ID] IN OUT
    braid open --as ID [--from BUNDLE] IN OUT
    braid lock [--device] [--max] IN OUT
    braid unlock [--device] IN OUT
    braid repass [--device] IN OUT
    braid inspect FILE
    braid gui   [--port 8787]        local GUI in your browser (also serves the REST API)
    braid serve [--port N]           REST API only

Passphrases are prompted for, or read from BRAID_PASSPHRASE / BRAID_NEW_PASSPHRASE
(the environment variables are for automation and tests).
The maximum tier needs a relay network and is available through the library API only.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys

from . import container, device
from .errors import BraidError
from .fsutil import discard, open_temp
from .identity import Identity, PublicBundle


def _pass(prompt: str, env: str = "BRAID_PASSPHRASE", confirm: bool = False) -> str:
    v = os.environ.get(env)
    if v is not None:
        return v
    p = getpass.getpass(prompt)
    if confirm and getpass.getpass("Repeat: ") != p:
        sys.exit("passphrases do not match")
    return p


def _read(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def _atomic_write_stream(path: str, fn) -> None:
    """Write to a temp file and rename only on success, so a failed
    authentication never leaves partial plaintext behind."""
    f, tmp = open_temp(path)
    try:
        with f:
            result = fn(f)
        os.replace(tmp, path)
        return result
    except BaseException:
        discard(tmp)
        raise


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="braid")
    sub = ap.add_subparsers(dest="cmd", required=True)
    idp = sub.add_parser("identity").add_subparsers(dest="sub", required=True).add_parser("new")
    idp.add_argument("name")
    idp.add_argument("--tier", default="high", choices=["standard", "high"])
    idp.add_argument("--out", required=True)
    idp.add_argument("--device", action="store_true")
    fp = sub.add_parser("fingerprint")
    fp.add_argument("bundle")
    s = sub.add_parser("seal")
    s.add_argument("--to", required=True)
    s.add_argument("--pin")
    s.add_argument("--sign-as")
    s.add_argument("--tier", choices=["standard", "high"])
    s.add_argument("--mode", choices=["normal", "fast"], default="normal",
                   help="signature mode: normal (~35 KB, strongest) or fast (~4.8 KB)")
    s.add_argument("inp")
    s.add_argument("out")
    o = sub.add_parser("open")
    o.add_argument("--as", dest="as_", required=True)
    o.add_argument("--from", dest="from_")
    o.add_argument("--require-normal", action="store_true", help="refuse fast-mode signatures")
    o.add_argument("inp")
    o.add_argument("out")
    for name in ("lock", "unlock", "repass"):
        p = sub.add_parser(name)
        p.add_argument("--device", action="store_true")
        if name == "lock":
            p.add_argument("--max", action="store_true", help="cascade cipher")
        p.add_argument("inp")
        p.add_argument("out")
    ins = sub.add_parser("inspect")
    ins.add_argument("file")
    for name in ("serve", "gui"):
        sv = sub.add_parser(name, help="run the local REST API" + (" and open the GUI" if name == "gui" else ""))
        sv.add_argument("--keystore", help="keystore folder (default: BRAID_HOME or ~/.braid)")
        sv.add_argument("--host", default="127.0.0.1")
        sv.add_argument("--port", type=int, default=8787 if name == "gui" else 0)
        sv.add_argument("--idle-lock", type=int, default=900, help="seconds; 0 disables")
        sv.add_argument("--mode", choices=["normal", "fast"], default="normal",
                        help="default signature mode for the API and GUI")
    a = ap.parse_args(argv)

    if a.cmd in ("serve", "gui"):
        from .server import serve
        serve(a.keystore, a.host, a.port, open_browser=a.cmd == "gui", idle_lock=a.idle_lock,
              default_mode=a.mode)
        return 0

    try:
        if a.cmd == "identity":
            bpath = os.path.splitext(a.out)[0] + ".bundle"
            if os.path.abspath(bpath) == os.path.abspath(a.out):
                sys.exit("braid: --out must not end in .bundle (that name is used for the public key)")
            for p in (a.out, bpath):
                if os.path.exists(p):
                    sys.exit(f"braid: {p} already exists; refusing to overwrite a key file")
            ident = Identity.generate(a.name, a.tier)
            ident.save(a.out, _pass("New identity passphrase: ", confirm=True),
                       device.get_or_create() if a.device else None)
            with open(bpath, "wb") as f:
                f.write(ident.bundle().to_bytes())
            print(f"identity: {a.out}\nbundle:   {bpath}\nfingerprint: {ident.bundle().fingerprint.hex()}")
        elif a.cmd == "fingerprint":
            print(PublicBundle.from_bytes(_read(a.bundle)).fingerprint.hex())
        elif a.cmd == "seal":
            to = container.ToRecipient(PublicBundle.from_bytes(_read(a.to)), tier=a.tier,
                                       expected_fingerprint=bytes.fromhex(a.pin) if a.pin else None)
            if a.pin is None:
                print("warning: recipient fingerprint not pinned (--pin); verify it out of band",
                      file=sys.stderr)
            signer = Identity.load(a.sign_as, _pass("Signer passphrase: ")) if a.sign_as else None
            with open(a.inp, "rb") as src:
                _atomic_write_stream(a.out, lambda dst: container.seal_stream(
                    src, dst, to, sign_as=signer, signing=a.mode))
        elif a.cmd == "open":
            me = Identity.load(a.as_, _pass("Identity passphrase: "))
            sender = PublicBundle.from_bytes(_read(a.from_)) if a.from_ else None
            with open(a.inp, "rb") as src:
                res = _atomic_write_stream(a.out, lambda dst: container.open_stream(
                    src, dst, container.AsRecipient(me), sender=sender,
                    min_signature="normal" if a.require_normal else "fast"))
            if res.signed and not res.sender_verified:
                print("warning: the object is signed, but the signature was NOT checked; pass "
                      "--from SENDER.bundle to verify who sent it", file=sys.stderr)
            print(json.dumps(res.__dict__, indent=2))
        elif a.cmd == "lock":
            to = container.ToLocal(_pass("Passphrase: ", confirm=True),
                                   device.get_or_create() if a.device else None)
            with open(a.inp, "rb") as src:
                _atomic_write_stream(a.out, lambda dst: container.seal_stream(
                    src, dst, to, cipher_tier="maximum" if a.max else "high"))
        elif a.cmd == "unlock":
            as_ = container.AsLocal(_pass("Passphrase: "), device.get_or_create() if a.device else None)
            with open(a.inp, "rb") as src:
                _atomic_write_stream(a.out, lambda dst: container.open_stream(src, dst, as_))
        elif a.cmd == "repass":
            dev = device.get_or_create() if a.device else None
            old = container.AsLocal(_pass("Current passphrase: "), dev)
            new = container.ToLocal(_pass("New passphrase: ", "BRAID_NEW_PASSPHRASE", confirm=True), dev)
            out = container.rewrap(_read(a.inp), old, new)
            _atomic_write_stream(a.out, lambda f: f.write(out))
        elif a.cmd == "inspect":
            print(json.dumps(container.inspect(_read(a.file)), indent=2))
    except BraidError as e:
        print(f"braid: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
