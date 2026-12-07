"""Regression tests for the December 2026 security audit (see SECURITY_AUDIT.md).
Each test reproduces the original attack and checks that it is now stopped."""
import base64
import http.client
import io
import json
import os
import socket
import threading
import time

import pytest

import braid.container as C
from braid import AuthenticationError, BraidError, FormatError, Identity, PolicyAuthority, PolicyError
from braid import Relay, RelayError, RelayNetwork, SignatureError
from braid.encoding import Reader, Writer, b64e, canonical_json, safe_json_loads
from braid.policy import Policy, PolicyStore
from braid.sdk import PAYLOAD_MAGIC, Braid, Keystore, safe_filename
from braid import server as S
from braid.signatures import ALG_ECDSA, ALG_MLDSA, ALG_SLHDSA, MODE_FAST, P384_N

FAST = (19 * 1024, 2, 1)


def _legacy_local(data: bytes, passphrase: str, signer=None) -> bytes:
    """Build a version-1 (pre-audit) object: no data-key commitment."""
    dk, oid = os.urandom(32), os.urandom(32)
    core = C.Core(C.CIPHER_AES, 4096, oid, C.FLAG_SIGNED if signer else 0,
                  signer.bundle().fingerprint if signer else b"", b"", 1)
    cb = core.encode()
    keysec = C._build_local(core, cb, dk, C.ToLocal(passphrase=passphrase, argon2=FAST))
    out = io.BytesIO()
    out.write(C.MAGIC + Writer().blob(cb).blob(keysec).getvalue())
    h = C._object_hasher(cb)
    C._encrypt_records(io.BytesIO(data), out, core, cb, dk, h)
    if signer:
        out.write(Writer().blob(signer.sig_key.sign(h.digest(), C.OBJECT_CONTEXT)).getvalue())
    return out.getvalue()


# ---------------------------------------------------------------- F-01 key commitment
def test_f01_equivocating_key_section_is_rejected(carol, dave):
    """A signer swaps in a key section that wraps a different data key (the
    building block of a key-commitment / 'invisible salamanders' attack). The
    commitment in the signed core stops it before any record is decrypted."""
    blob = C.seal(b"the real contract", C.ToRecipient(dave.bundle()), sign_as=carol, signing=MODE_FAST)
    src = io.BytesIO(blob)
    cb, core, _ = C._read_header(src)
    rest = src.read()
    assert core.version == 2 and len(core.dk_commit) == 32
    other_dk = os.urandom(32)
    evil_keysec = C._build_public(core, cb, other_dk, C.ToRecipient(dave.bundle()))
    evil = C.MAGIC + Writer().blob(cb).blob(evil_keysec).getvalue() + rest
    with pytest.raises(AuthenticationError, match="commitment"):
        C.open_(evil, C.AsRecipient(dave), sender=carol.bundle())


def test_f01_injected_multi_entry_does_not_block_the_real_one(carol, dave):
    blob = C.seal(b"x", [C.ToRecipient(dave.bundle()), C.ToRecipient(carol.bundle())])
    src = io.BytesIO(blob)
    cb, core, keysec = C._read_header(src)
    rest = src.read()
    r = Reader(keysec)
    r.u8()
    subs = C._parse_multi(r)
    junk = C._build_public(core, cb, os.urandom(32), C.ToRecipient(dave.bundle()))
    w = Writer().u8(C.MODE_MULTI).u8(len(subs) + 1).blob(junk)
    for s in subs:
        w.blob(s)
    evil = C.MAGIC + Writer().blob(cb).blob(w.getvalue()).getvalue() + rest
    assert C.open_(evil, C.AsRecipient(dave))[0] == b"x"


def test_f01_legacy_objects_only_where_equivocation_is_impossible(carol):
    assert C.unlock(_legacy_local(b"old file", "pw-12345678"), passphrase="pw-12345678") == b"old file"
    with pytest.raises(FormatError, match="older Braid"):
        C.unlock(_legacy_local(b"old", "pw-12345678", signer=carol), passphrase="pw-12345678")


def test_f01_keystore_upgrades_old_files_on_unlock(tmp_path):
    b = Braid.open(str(tmp_path / "ks"))
    b.create_identity("old", "old-passphrase", tier="standard")
    ident = b._me()
    ks = b.keystore
    open(ks._p("identity.id"), "wb").write(_legacy_local(ident.to_bytes(), "old-passphrase"))
    b.lock()
    b.unlock("old-passphrase")
    assert C.inspect(open(ks._p("identity.id"), "rb").read())["version"] == 2


# ---------------------------------------------------------------- F-02 relay fetch
def test_f02_stranger_cannot_drain_relay_mailboxes():
    net = RelayNetwork([Relay(f"r{i}") for i in range(5)])
    al = Identity.generate("al", "maximum", network=net, threshold=3)
    bo = Identity.generate("bo", "maximum", network=net, threshold=3)
    blob = C.seal(b"secret", C.ToRecipient(bo.bundle(), sender=al, network=net))
    tid = next(iter(net.relays.values()))._mailbox and list(next(iter(net.relays.values()))._mailbox)[0][0]
    for rel in net.relays.values():
        with pytest.raises(RelayError, match="not authorised"):
            rel.fetch(tid, bo.bundle().relay["device_id"], os.urandom(32))
    assert C.open_(blob, C.AsRecipient(bo, network=net))[0] == b"secret"


# ---------------------------------------------------------------- F-03 policy chain
def test_f03_policy_survives_restart_after_revocation(tmp_path):
    auth = PolicyAuthority.generate()
    path = str(tmp_path / "policy.json")
    st = PolicyStore(auth.verify_key(), path)
    st.update(auth.issue(1, signatures={ALG_ECDSA: "revoked"}))
    body = json.loads(auth.issue(2, signatures={ALG_ECDSA: "revoked"}))["body"]
    sig = auth.key.sign(canonical_json(body), b"policy", _algs=(ALG_MLDSA, ALG_SLHDSA))
    st.update(canonical_json({"body": body, "sig": b64e(sig)}))
    again = PolicyStore(auth.verify_key(), path)
    assert again.current.version == 2
    assert again.current.body["signatures"][ALG_ECDSA] == "revoked"
    with pytest.raises(PolicyError):           # still no rollback
        again.update(auth.issue(1))


# ---------------------------------------------------------------- F-07 / F-08 local mode
def test_f07_one_local_entry_per_object():
    with pytest.raises(ValueError):
        C.seal(b"x", [C.ToLocal(passphrase="password-1", argon2=FAST),
                      C.ToLocal(passphrase="password-2", argon2=FAST)])
    a = C.seal(b"x", C.ToLocal(passphrase="password-1", argon2=FAST))
    cb, core, ks = C._read_header(io.BytesIO(a))
    rest = a[4 + 4 + len(cb) + 4 + len(ks):]
    multi = Writer().u8(C.MODE_MULTI).u8(2).blob(ks).blob(ks).getvalue()
    evil = C.MAGIC + Writer().blob(cb).blob(multi).getvalue() + rest
    with pytest.raises(FormatError, match="at most one"):
        C.unlock(evil, passphrase="password-1")


def test_f08_hostile_argon2_salt_is_a_format_error():
    blob = C.lock(b"x", passphrase="pw-12345678", argon2=FAST)
    cb, core, ks = C._read_header(io.BytesIO(blob))
    r = Reader(ks)
    r.u8(), r.u8()
    salt = r.blob()
    evil_ks = ks[:2] + Writer().blob(b"abc").getvalue() + ks[2 + 4 + len(salt):]
    off = 4 + 4 + len(cb)
    evil = blob[:off] + Writer().blob(evil_ks).getvalue() + blob[off + 4 + len(ks):]
    with pytest.raises(FormatError):
        C.unlock(evil, passphrase="pw-12345678")


# ---------------------------------------------------------------- F-09 payload metadata
def _payload(meta: dict, body=b"body") -> bytes:
    return PAYLOAD_MAGIC + Writer().blob(canonical_json(meta)).getvalue() + body


@pytest.mark.parametrize("name,expect", [
    (12345, None), ("invoice‮fdp.exe", "invoicefdp.exe"), ("..\\..\\Windows\\x.dll", "x.dll"),
    ("CON .txt", "_CON .txt"), ("COM¹.log", "_COM¹.log"), ("ok.pdf", "ok.pdf")])
def test_f09_received_names_are_sanitised(dave, name, expect):
    sdk = Braid.from_identity(dave)
    d = sdk.decrypt(C.seal(_payload({"kind": "file", "name": name, "mime": "<script>"}),
                           C.ToRecipient(dave.bundle())))
    assert d.name == expect and d.mime is None


def test_f09_decrypt_file_survives_hostile_name(dave, tmp_path):
    sdk = Braid.from_identity(dave)
    p = tmp_path / "in.brd"
    p.write_bytes(C.seal(_payload({"kind": "file", "name": 7}), C.ToRecipient(dave.bundle())))
    out = tmp_path / "out"
    out.mkdir()
    d = sdk.decrypt_file(str(p), str(out))
    assert os.path.dirname(d.path) == str(out) and open(d.path, "rb").read() == b"body"
    assert [f for f in os.listdir(out)] == [os.path.basename(d.path)]   # no temp files left


# ---------------------------------------------------------------- F-11 JSON limits
def test_f11_hostile_json_fails_fast(dave):
    for raw in (b"9" * 100_000, b"[" * 100_000, b"NaN", b'{"a": Infinity}'):
        t = time.perf_counter()
        with pytest.raises(FormatError):
            safe_json_loads(raw)
        assert time.perf_counter() - t < 0.5
    sdk = Braid.from_identity(dave)
    d = sdk.decrypt(C.seal(_payload({"kind": "json"}, b"9" * 2_000_000), C.ToRecipient(dave.bundle())))
    t = time.perf_counter()
    with pytest.raises(FormatError):
        d.json
    assert time.perf_counter() - t < 1


def test_bundle_relay_section_types_are_checked(carol):
    body = dict(carol.bundle().body, tier="high")
    body["relay"] = {"device_id": "d", "relays": [["not", "a", "string"], "r2"], "threshold": 2}
    from braid.identity import PublicBundle
    with pytest.raises(FormatError):
        PublicBundle(body, b"")
    body["relay"] = {"device_id": "d", "relays": ["r1", "r1"], "threshold": 2}
    with pytest.raises(FormatError):
        PublicBundle(body, b"")


# ---------------------------------------------------------------- F-15 malleability
def test_f15_ecdsa_signatures_are_canonical_low_s(carol):
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
    vk, req = carol.sig_key.verify_key(), Policy.bootstrap().required_sig_algs()
    for _ in range(8):
        s = carol.sig_key.sign(b"m", b"ctx", MODE_FAST)
        r = Reader(s)
        mid, n = r.u8(), r.u8()
        parts = [(r.blob(), r.blob()) for _ in range(n)]
        w = Writer().u8(mid).u8(n)
        for alg, sg in parts:
            if alg == ALG_ECDSA.encode():
                rr, ss = decode_dss_signature(sg)
                assert ss <= P384_N // 2
                sg = encode_dss_signature(rr, P384_N - ss)
            w.blob(alg).blob(sg)
        with pytest.raises(SignatureError):
            vk.verify(b"m", w.getvalue(), b"ctx", req)


# ---------------------------------------------------------------- server
@pytest.fixture()
def srv(tmp_path):
    s = S.make_server(Braid.open(str(tmp_path / "ks")), token="t" * 43, idle_lock=0)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s
    s.shutdown()
    s.server_close()


def _call(s, method, path, body=b"", headers=None):
    port = s.server_address[1]
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    c.request(method, path, body=body, headers={"Host": f"127.0.0.1:{port}",
                                                "Authorization": "Bearer " + s.token, **(headers or {})})
    r = c.getresponse()
    out = r.status, dict(r.getheaders()), r.read()
    c.close()
    return out


def _opts(o):
    return base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")


def test_f04_non_ascii_file_names_work(srv):
    j = {"Content-Type": "application/json"}
    _call(srv, "POST", "/v1/identity", json.dumps({"name": "ru", "passphrase": "ru-passphrase",
                                                   "tier": "standard"}).encode(), j)
    st, hd, enc = _call(srv, "POST", "/v1/encrypt/file", "привет".encode(),
                        {"X-Braid-Options": _opts({"name": "отчёт.pdf"}),
                         "Content-Type": "application/octet-stream"})
    assert st == 200 and "filename*=UTF-8''%D0%BE%D1%82%D1%87%D1%91%D1%82.pdf.brd" in hd["Content-Disposition"]
    st, hd, body = _call(srv, "POST", "/v1/decrypt/file", enc, {"Content-Type": "application/octet-stream"})
    assert st == 200 and body == "привет".encode() and "%D0%BE" in hd["Content-Disposition"]


def test_f05_every_passphrase_check_shares_the_slowdown(srv):
    j = {"Content-Type": "application/json"}
    _call(srv, "POST", "/v1/identity", json.dumps({"name": "x", "passphrase": "real-passphrase",
                                                   "tier": "standard"}).encode(), j)
    for i in range(3):
        _call(srv, "POST", "/v1/passphrase", json.dumps({"old": f"guess-{i}xx", "new": "new-passphrase"}).encode(), j)
    _call(srv, "POST", "/v1/unlock", json.dumps({"passphrase": "another-guess"}).encode(), j)
    assert srv.unlock_failures == 4
    st, _, _ = _call(srv, "POST", "/v1/unlock", json.dumps({"passphrase": "real-passphrase"}).encode(), j)
    assert st == 200 and srv.unlock_failures == 0


def test_f10_idle_connections_cannot_exhaust_the_server(tmp_path, monkeypatch):
    monkeypatch.setattr(S, "MAX_CONCURRENT", 2)
    s = S.make_server(Braid.open(str(tmp_path / "ks")), token="t" * 43, idle_lock=0)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        assert S.Handler.timeout and S.Handler.timeout <= 120
        port = s.server_address[1]
        idle = [socket.create_connection(("127.0.0.1", port)) for _ in range(2)]
        time.sleep(0.3)
        extra = socket.create_connection(("127.0.0.1", port))
        extra.settimeout(5)
        assert extra.recv(1) == b""          # refused at the cap, not queued forever
        extra.close()
        for c in idle:
            c.close()
        time.sleep(0.3)
        assert _call(s, "GET", "/v1/status")[0] == 200
    finally:
        s.shutdown()
        s.server_close()


def test_f12_weak_api_token_refused(tmp_path):
    with pytest.raises(ValueError):
        S.make_server(Braid.open(str(tmp_path / "ks")), token="1234", idle_lock=0)


def test_f13_discovery_only_trusts_local_urls(tmp_path):
    from braid.client import BraidClient
    ks = tmp_path / "ks"
    ks.mkdir()
    (ks / "server.json").write_text(json.dumps({"url": "http://evil.example:80", "token": "x" * 43}))
    assert S.find_running(str(ks)) is None
    with pytest.raises(ValueError):
        BraidClient.local(str(ks))
    assert S.local_url("http://127.0.0.1:8787") and not S.local_url("https://127.0.0.1:8787")


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_f06_keystore_files_are_owner_only(tmp_path):
    b = Braid.open(str(tmp_path / "ks"))
    b.create_identity("p", "p-passphrase", tier="standard")
    assert os.stat(tmp_path / "ks").st_mode & 0o077 == 0
    for f in os.listdir(tmp_path / "ks"):
        assert os.stat(tmp_path / "ks" / f).st_mode & 0o077 == 0


# ---------------------------------------------------------------- CLI / device
def test_f14_cli_never_overwrites_key_files(tmp_path, monkeypatch):
    from braid import cli
    monkeypatch.setenv("BRAID_PASSPHRASE", "cli-passphrase")
    with pytest.raises(SystemExit):
        cli.main(["identity", "new", "a", "--tier", "standard", "--out", str(tmp_path / "a.bundle")])
    assert not (tmp_path / "a.bundle").exists()
    assert cli.main(["identity", "new", "a", "--tier", "standard", "--out", str(tmp_path / "a.id")]) == 0
    before = (tmp_path / "a.id").read_bytes()
    with pytest.raises(SystemExit):
        cli.main(["identity", "new", "a", "--tier", "standard", "--out", str(tmp_path / "a.id")])
    assert (tmp_path / "a.id").read_bytes() == before


def test_f18_cli_warns_when_signature_is_not_checked(tmp_path, monkeypatch, capsys):
    from braid import cli
    monkeypatch.setenv("BRAID_PASSPHRASE", "cli-passphrase")
    cli.main(["identity", "new", "a", "--tier", "standard", "--out", str(tmp_path / "a.id")])
    (tmp_path / "m.txt").write_bytes(b"hello")
    cli.main(["seal", "--to", str(tmp_path / "a.bundle"), "--sign-as", str(tmp_path / "a.id"),
              "--mode", "fast", str(tmp_path / "m.txt"), str(tmp_path / "m.brd")])
    capsys.readouterr()
    cli.main(["open", "--as", str(tmp_path / "a.id"), str(tmp_path / "m.brd"), str(tmp_path / "o.txt")])
    assert "NOT checked" in capsys.readouterr().err


def test_f17_device_key_creation_is_exclusive(tmp_path):
    from braid.fsutil import create_private
    p = str(tmp_path / "k")
    assert create_private(p, b"first") and not create_private(p, b"second")
    assert open(p, "rb").read() == b"first"
