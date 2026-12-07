"""SDK and REST API: functionality, then attacks on the new surface."""
import base64
import http.client
import io
import json
import os
import threading
import time

import pytest

import braid.container as C
from braid import AuthenticationError, BraidError, PolicyError
from braid.client import BraidAPIError, BraidClient
from braid.encoding import Writer, canonical_json
from braid.sdk import PAYLOAD_MAGIC, Braid, LockedError, armor, dearmor, safe_filename
from braid.server import make_server


@pytest.fixture(scope="module")
def people(tmp_path_factory):
    root = tmp_path_factory.mktemp("ks")
    a, b, c = (Braid.open(str(root / n)) for n in ("alice", "bob", "carol"))
    a.create_identity("alice", "alice-passphrase")
    b.create_identity("bob", "bob-passphrase", tier="standard")
    c.create_identity("carol", "carol-passphrase")
    a.add_contact("bob", b.my_bundle(), b.identity_info()["fingerprint"])
    b.add_contact("alice", a.my_bundle(), a.identity_info()["fingerprint"])
    return a, b, c, root


# ------------------------------------------------------------------ SDK basics
def test_every_kind_roundtrips(people):
    a, b, _, _ = people
    assert b.decrypt(a.encrypt_text("héllo ✓", to=["bob"])).text == "héllo ✓"
    assert b.decrypt(a.encrypt_json({"k": [1, None, "x"]}, to=["bob"])).json == {"k": [1, None, "x"]}
    raw = os.urandom(5000)
    d = b.decrypt(a.encrypt(raw, to=["bob"]))
    assert d.kind == "bytes" and d.data == raw


def test_multi_recipient_and_self_copy(people):
    a, b, c, _ = people
    msg = a.encrypt_text("for bob and me", to=["bob"])
    assert b.decrypt(msg).text == a.decrypt(msg).text == "for bob and me"
    assert b.decrypt(msg).recipients == 2
    with pytest.raises(AuthenticationError):
        c.decrypt(msg)


def test_sender_verification(people):
    a, b, c, _ = people
    d = b.decrypt(a.encrypt_text("x", to=["bob"]))
    assert d.verified and d.sender == "alice"
    d = b.decrypt(a.encrypt_text("x", to=["bob"], sign=False))
    assert not d.verified and any("not signed" in w for w in d.warnings)
    # carol is not in bob's contacts: her signature cannot be attributed
    c.add_contact("bob", b.my_bundle(), b.identity_info()["fingerprint"])
    d = b.decrypt(c.encrypt_text("hi", to=["bob"]))
    assert d.signed and not d.verified and d.sender is None


def test_password_sharing(people):
    a, _, _, _ = people
    msg = a.encrypt_text("pw only", include_self=False, passphrase="correct horse")
    fresh = Braid()        # someone with no Braid identity at all
    assert fresh.decrypt(msg, passphrase="correct horse").text == "pw only"
    with pytest.raises(AuthenticationError):
        fresh.decrypt(msg, passphrase="wrong horse!")
    with pytest.raises(PolicyError):
        a.encrypt_text("x", passphrase="short")


def test_files_keep_their_name_privately(people, tmp_path):
    a, b, _, _ = people
    src = tmp_path / "Q3 salaries.xlsx"
    src.write_bytes(os.urandom(200_000))
    enc = a.encrypt_file(str(src), str(tmp_path / "x.brd"), to=["bob"])
    assert b"salaries" not in open(enc, "rb").read()          # the name is encrypted too
    out = tmp_path / "inbox"
    out.mkdir()
    d = b.decrypt_file(enc, str(out))
    assert d.name == "Q3 salaries.xlsx" and open(d.path, "rb").read() == src.read_bytes()
    d2 = b.decrypt_file(enc, str(out))
    assert d2.path.endswith("Q3 salaries (1).xlsx")          # never overwrites


def test_armor_survives_copy_paste(people):
    a, b, _, _ = people
    msg = a.encrypt_text("pasted", to=["bob"])
    mangled = "Hi Bob, here it is:\r\n\r\n" + msg.replace("\n", "\r\n   ") + "\n\nCheers"
    assert b.decrypt(mangled).text == "pasted"
    with pytest.raises(BraidError):
        dearmor("no message here")


def test_identity_lock_and_wrong_passphrase(people, tmp_path):
    _, _, _, root = people
    b2 = Braid.open(str(root / "bob"))
    with pytest.raises(LockedError):
        b2.encrypt_text("x", to=[])
    with pytest.raises(AuthenticationError):
        b2.unlock("not bob's passphrase")
    b2.unlock("bob-passphrase")
    assert [c["name"] for c in b2.contacts()] == ["alice"]


# ------------------------------------------------------------- SDK attacks
def test_contact_requires_matching_fingerprint(people):
    a, _, c, _ = people
    with pytest.raises(PolicyError):
        a.add_contact("carol", c.my_bundle(), "00" * 32)
    a.add_contact("carol", c.my_bundle(), c.identity_info()["fingerprint_display"])  # spaced form ok
    with pytest.raises(PolicyError):
        a.add_contact("carol2", c.my_bundle(), c.identity_info()["fingerprint"])     # same key twice
    a.remove_contact("carol")


def test_tampered_contact_store_is_detected(people):
    _, _, _, root = people
    p = root / "alice" / "contacts.brd"
    good = p.read_bytes()
    bad = bytearray(good)
    bad[-30] ^= 1
    p.write_bytes(bytes(bad))
    try:
        with pytest.raises(AuthenticationError):
            Braid.open(str(root / "alice")).unlock("alice-passphrase")
    finally:
        p.write_bytes(good)


def test_hostile_file_name_cannot_escape_folder(people, tmp_path):
    a, b, _, _ = people
    me = b._identity
    evil = PAYLOAD_MAGIC + Writer().blob(canonical_json(
        {"kind": "file", "name": "..\\..\\..\\Windows\\evil.dll"})).getvalue() + b"MZ"
    blob = C.seal(evil, C.ToRecipient(me.bundle()))
    out = tmp_path / "safe"
    out.mkdir()
    (tmp_path / "x.brd").write_bytes(blob)
    d = b.decrypt_file(str(tmp_path / "x.brd"), str(out))
    assert os.path.dirname(os.path.abspath(d.path)) == str(out) and d.path.endswith("evil.dll")
    for name in ("../a", "CON", "a:b", "\x00x", "..", "aux.txt"):
        s = safe_filename(name)
        assert "/" not in s and "\\" not in s and ":" not in s and s not in ("..", "CON")


def test_failed_file_decrypt_leaves_nothing(people, tmp_path):
    a, b, _, _ = people
    src = tmp_path / "doc.txt"
    src.write_bytes(os.urandom(300_000))
    enc = tmp_path / "doc.brd"
    a.encrypt_file(str(src), str(enc), to=["bob"])
    t = bytearray(enc.read_bytes())
    t[-500] ^= 1
    enc.write_bytes(bytes(t))
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(BraidError):
        b.decrypt_file(str(enc), str(out))
    assert list(out.iterdir()) == []


def test_downgraded_entry_in_multi_recipient_is_refused(people):
    """A co-recipient entry addressed to me but weaker than my tier must be rejected,
    not skipped in favour of another entry."""
    a, b, c, _ = people
    weak = C.Policy.bootstrap()
    weak.body["strands"]["code-hqc256"] = "revoked"
    me = c._identity
    blob = C.seal(b"x", [C.ToRecipient(b._identity.bundle()), C.ToRecipient(me.bundle(), policy=weak)])
    with pytest.raises(PolicyError):
        C.open_(blob, C.AsRecipient(me))


# ------------------------------------------------------------------- server
@pytest.fixture()
def server(tmp_path):
    srv = make_server(Braid.open(str(tmp_path / "ks")), token="t" * 43, max_body=2_000_000,
                      idle_lock=0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def raw(srv, method, path, body=b"", headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=60)
    h = {"Host": f"127.0.0.1:{srv.server_address[1]}", **(headers or {})}
    conn.request(method, path, body=body, headers=h)
    r = conn.getresponse()
    out = (r.status, dict(r.getheaders()), r.read())
    conn.close()
    return out


def test_api_end_to_end(server, people, tmp_path):
    a, _, _, _ = people
    cl = BraidClient(server.url, server.token)
    st = cl.status()
    assert (st["has_identity"], st["unlocked"], st["idle_lock_seconds"]) == (False, False, 0)
    assert st["default_mode"] == "normal" and st["modes"] == ["normal", "fast"]
    cl.create_identity("dora", "dora-passphrase")
    cl.lock()
    with pytest.raises(BraidAPIError) as e:
        cl.encrypt_text("x")
    assert e.value.status == 423
    cl.unlock("dora-passphrase")
    a.add_contact("dora", cl.bundle(), cl.status()["identity"]["fingerprint"])
    cl.add_contact("alice", a.my_bundle(), a.identity_info()["fingerprint"])
    msg = cl.encrypt_text("from dora", to=["alice"])
    assert a.decrypt(msg).text == "from dora" and a.decrypt(msg).sender == "dora"
    assert cl.decrypt(a.encrypt_text("to dora", to=["dora"]))["sender"] == "alice"
    assert cl.decrypt(cl.encrypt_json({"n": 1}))["json"] == {"n": 1}
    assert cl.decrypt(cl.encrypt_bytes(b"\x00\x01"))["data"] == b"\x00\x01"
    f = tmp_path / "pic.png"
    f.write_bytes(os.urandom(100_000))
    enc = cl.encrypt_file(str(f), to=["alice"])
    out = tmp_path / "o"
    out.mkdir()
    info = cl.decrypt_file(enc, str(out))
    assert open(info["path"], "rb").read() == f.read_bytes() and info["name"] == "pic.png"
    cl.remove_contact("alice")
    assert cl.contacts() == []
    a.remove_contact("dora")


def test_api_rejects_missing_or_wrong_token(server):
    assert raw(server, "GET", "/v1/status")[0] == 401
    assert raw(server, "GET", "/v1/status", headers={"Authorization": "Bearer nope"})[0] == 401
    assert raw(server, "GET", "/v1/status", headers={"Authorization": "Bearer " + server.token})[0] == 200


def test_api_blocks_dns_rebinding_and_cross_site(server):
    auth = {"Authorization": "Bearer " + server.token}
    assert raw(server, "GET", "/v1/status", headers={**auth, "Host": "evil.example:8787"})[0] == 403
    assert raw(server, "GET", "/", headers={"Host": "attacker.test"})[0] == 403
    assert raw(server, "GET", "/v1/status", headers={**auth, "Origin": "https://evil.example"})[0] == 403
    assert raw(server, "GET", "/v1/status", headers={**auth, "Sec-Fetch-Site": "cross-site"})[0] == 403
    st, h, _ = raw(server, "GET", "/v1/status", headers={**auth, "Origin": server.url})
    assert st == 200 and not any(k.lower().startswith("access-control") for k in h)


def test_gui_page_hardening(server):
    st, h, body = raw(server, "GET", "/")
    assert st == 200 and b"token" not in body.split(b"<script")[0].lower().replace(b"#token", b"")
    assert "script-src 'self'" in h["Content-Security-Policy"] and h["X-Frame-Options"] == "DENY"
    assert h["Cache-Control"] == "no-store" and h["Referrer-Policy"] == "no-referrer"
    for evil in ("/../braid/sdk.py", "/..%2fsdk.py", "/app.js/../../sdk.py", "/gui/../sdk.py"):
        assert raw(server, "GET", evil)[0] in (404, 400)


def test_api_input_limits(server):
    auth = {"Authorization": "Bearer " + server.token}
    st, _, _ = raw(server, "POST", "/v1/encrypt", b"x" * 2_000_001,
                   {**auth, "Content-Type": "application/json"})
    assert st == 413
    assert raw(server, "POST", "/v1/unlock", b'{"passphrase":"x"}', {**auth, "Content-Type": "text/plain"})[0] == 415
    assert raw(server, "POST", "/v1/unlock", b"{not json", {**auth, "Content-Type": "application/json"})[0] == 400
    assert raw(server, "POST", "/v1/unlock", b"[]", {**auth, "Content-Type": "application/json"})[0] == 400


def test_api_errors_do_not_echo_secrets(server):
    auth = {"Authorization": "Bearer " + server.token, "Content-Type": "application/json"}
    raw(server, "POST", "/v1/identity", json.dumps({"name": "e", "passphrase": "e-passphrase"}).encode(), auth)
    secret = "hunter2-very-secret"
    st, _, body = raw(server, "POST", "/v1/unlock", json.dumps({"passphrase": secret}).encode(), auth)
    assert st == 400 and secret.encode() not in body
    st, _, body = raw(server, "POST", "/v1/decrypt", json.dumps(
        {"armored": "garbage " + secret, "passphrase": secret}).encode(), auth)
    assert st in (400, 423) and secret.encode() not in body


def test_idle_auto_lock(tmp_path):
    srv = make_server(Braid.open(str(tmp_path / "ks")), token="x" * 40, idle_lock=1)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        cl = BraidClient(srv.url, srv.token)
        cl.create_identity("idle", "idle-passphrase")
        assert cl.status()["unlocked"]
        srv.last_used -= 10
        time.sleep(6)
        assert srv.sdk.unlocked is False
    finally:
        srv.shutdown()
        srv.server_close()


def test_two_servers_cannot_share_a_port(tmp_path):
    """Windows lets SO_REUSEADDR sockets share a port; requests then hit either
    server at random and a valid GUI link fails half the time."""
    a = make_server(Braid.open(str(tmp_path / "a")), token="a" * 43, idle_lock=0)
    try:
        with pytest.raises(OSError):
            make_server(Braid.open(str(tmp_path / "b")), port=a.server_address[1],
                        token="b" * 43, idle_lock=0)
    finally:
        a.server_close()


def test_gui_command_reuses_the_running_server(tmp_path, monkeypatch):
    from braid import server as S
    ks = str(tmp_path / "ks")
    srv = make_server(Braid.open(ks), token="r" * 43, idle_lock=0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        S.write_discovery(srv, ks)
        assert S.find_running(ks)["token"] == "r" * 43
        opened = []
        monkeypatch.setattr(S.webbrowser, "open", opened.append)
        S.serve(ks, port=0, open_browser=True)            # returns at once: already running
        assert opened == [f"{srv.url}/#token={'r' * 43}"]
    finally:
        srv.shutdown()
        srv.server_close()
    assert S.find_running(ks) is None                       # stale discovery file is ignored
