"""Functional correctness: does Braid do what it says when nobody is attacking it?"""
import os
import subprocess
import sys

import pytest

from braid import (AsLocal, AsRecipient, AuthenticationError, Session, ToLocal, ToRecipient,
                   inspect, lock, open_, rewrap, seal, unlock)
from braid import shamir
from conftest import FAST_ARGON, split_object

SIZES = [0, 1, 63, 64, 65, 4096, 4097, 3 * 4096, 3 * 4096 + 7]


@pytest.mark.parametrize("size", SIZES)
def test_roundtrip_all_tiers(size, alice, bob, carol, dave, net):
    data = os.urandom(size)
    for rcpt, kw in ((dave, {}), (carol, {}), (bob, dict(sender=alice, network=net))):
        blob = seal(data, ToRecipient(rcpt.bundle(), **kw), chunk_size=4096)
        pt, res = open_(blob, AsRecipient(rcpt, network=net))
        assert pt == data
        assert res.tier == rcpt.tier


def test_tier_contents(alice, bob, carol, dave, net):
    expect = {
        "standard": ["classical-p384", "lattice-mlkem1024"],
        "high": ["classical-p384", "lattice-mlkem1024", "code-hqc256"],
        "maximum": ["classical-p384", "lattice-mlkem1024", "code-hqc256", "relay-shamir"],
    }
    for rcpt, kw in ((dave, {}), (carol, {}), (bob, dict(sender=alice, network=net))):
        _, res = open_(seal(b"x", ToRecipient(rcpt.bundle(), **kw)), AsRecipient(rcpt, network=net))
        assert res.strands == expect[rcpt.tier]
    _, res = open_(seal(b"x", ToRecipient(bob.bundle(), sender=alice, network=net)),
                   AsRecipient(bob, network=net))
    assert res.cipher == "aes256-gcm-siv+chacha20-poly1305"


def test_sender_can_raise_tier(carol, dave):
    blob = seal(b"x", ToRecipient(dave.bundle(), tier="high"))
    _, res = open_(blob, AsRecipient(dave))
    assert res.tier == "high"


def test_signed_object(alice, carol):
    blob = seal(b"hello", ToRecipient(carol.bundle()), sign_as=alice)
    pt, res = open_(blob, AsRecipient(carol), sender=alice.bundle())
    assert pt == b"hello" and res.signed and res.sender_verified


def test_shamir_any_k_subset():
    import itertools
    s = os.urandom(32)
    shares = shamir.split(s, 3, 5)
    for sub in itertools.combinations(shares, 3):
        assert shamir.combine(list(sub)) == s


def test_local_factors():
    data = os.urandom(10000)
    dev = os.urandom(32)
    cust = {f"hsm-{i}": os.urandom(32) for i in range(3)}
    assert unlock(lock(data, "pw", argon2=FAST_ARGON), "pw") == data
    assert unlock(lock(data, device_secret=dev), device_secret=dev) == data
    blob = lock(data, "pw", dev, cust, threshold=2, argon2=FAST_ARGON, cipher_tier="maximum")
    two = {k: cust[k] for k in ("hsm-0", "hsm-2")}
    assert unlock(blob, "pw", dev, two) == data
    with pytest.raises(AuthenticationError):
        unlock(blob, "pw", dev, {"hsm-1": cust["hsm-1"]})


def test_rewrap_passphrase_keeps_data_bytes():
    data = os.urandom(50000)
    old = lock(data, "old", argon2=FAST_ARGON, chunk_size=4096)
    new = rewrap(old, AsLocal("old"), ToLocal("new", argon2=FAST_ARGON))
    assert unlock(new, "new") == data
    with pytest.raises(AuthenticationError):
        unlock(new, "old")
    ro, rn = split_object(old)["records"], split_object(new)["records"]
    assert old[ro[0][0]:] == new[rn[0][0]:], "data chunks must be untouched by rewrap"


def test_received_object_converted_to_at_rest(carol):
    """The concept's rule: data at rest is wrapped with symmetric keys only."""
    blob = seal(b"payroll", ToRecipient(carol.bundle()))
    at_rest = rewrap(blob, AsRecipient(carol), ToLocal("disk-pw", argon2=FAST_ARGON))
    info = inspect(at_rest)
    assert info["mode"] == "local" and "strands" not in info
    assert unlock(at_rest, "disk-pw") == b"payroll"


def test_identity_persistence(tmp_path, carol):
    p = tmp_path / "carol.id"
    carol.save(str(p), "idpw")
    from braid import Identity
    again = Identity.load(str(p), "idpw")
    assert again.bundle().fingerprint == carol.bundle().fingerprint
    blob = seal(b"x", ToRecipient(carol.bundle()))
    assert open_(blob, AsRecipient(again))[0] == b"x"
    with pytest.raises(AuthenticationError):
        Identity.load(str(p), "wrong")


def test_session_ratchet():
    root = os.urandom(32)
    a, b = Session(root, True), Session(root, False)
    msgs = [a.encrypt(f"m{i}".encode()) for i in range(5)]
    assert b.decrypt(msgs[0]) == b"m0"
    assert b.decrypt(msgs[3]) == b"m3"      # skip ahead
    assert b.decrypt(msgs[1]) == b"m1"      # late arrival
    with pytest.raises(AuthenticationError):
        b.decrypt(msgs[1])                  # replay
    assert a.decrypt(b.encrypt(b"reply")) == b"reply"
    fresh = os.urandom(32)
    a.rebraid(fresh)
    b.rebraid(fresh)
    assert b.decrypt(a.encrypt(b"after")) == b"after"


@pytest.mark.skipif(sys.platform != "win32", reason="DPAPI is Windows-only")
def test_device_secret_dpapi(tmp_path):
    from braid import device
    p = str(tmp_path / "device.key")
    s1 = device.get_or_create(p)
    s2 = device.get_or_create(p)
    assert s1 == s2 and len(s1) == 32
    assert open(p, "rb").read() != s1  # stored protected, not raw


def test_cli_end_to_end(tmp_path):
    env = dict(os.environ, BRAID_PASSPHRASE="cli-pass", PYTHONPATH=os.getcwd())
    run = lambda *a: subprocess.run([sys.executable, "-m", "braid.cli", *a], env=env,
                                    capture_output=True, text=True, cwd=tmp_path)
    src = tmp_path / "doc.txt"
    src.write_bytes(os.urandom(200000))
    assert run("lock", "doc.txt", "doc.brd").returncode == 0
    assert run("unlock", "doc.brd", "doc.out").returncode == 0
    assert (tmp_path / "doc.out").read_bytes() == src.read_bytes()
    r = run("identity", "new", "erin", "--out", "erin.id")
    assert r.returncode == 0, r.stderr
    fp = run("fingerprint", "erin.bundle").stdout.strip()
    assert run("seal", "--to", "erin.bundle", "--pin", fp, "doc.txt", "doc.sealed").returncode == 0
    assert run("open", "--as", "erin.id", "doc.sealed", "doc.opened").returncode == 0
    assert (tmp_path / "doc.opened").read_bytes() == src.read_bytes()
    bad = run("seal", "--to", "erin.bundle", "--pin", "00" * 32, "doc.txt", "x.sealed")
    assert bad.returncode == 2 and not (tmp_path / "x.sealed").exists()
    # tampered file: failure must leave no partial plaintext behind
    blob = bytearray((tmp_path / "doc.brd").read_bytes())
    blob[-100] ^= 1
    (tmp_path / "bad.brd").write_bytes(bytes(blob))
    r = run("unlock", "bad.brd", "bad.out")
    assert r.returncode == 2 and not (tmp_path / "bad.out").exists()
