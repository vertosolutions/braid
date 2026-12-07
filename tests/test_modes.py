"""Fast and normal signature modes: function, size, and attacks on the mode itself."""
import threading
import time

import pytest

from braid import PolicyAuthority, SignatureError
from braid.client import BraidAPIError, BraidClient
from braid.container import AsRecipient, ToRecipient, open_, seal
from braid.encoding import Reader, Writer
from braid.policy import Policy
from braid.sdk import Braid, BraidError
from braid.server import make_server
from braid.signatures import ALG_ECDSA, ALG_MLDSA, ALG_SLHDSA, MODE_FAST, MODE_NORMAL

CTX = b"test-ctx"


def _parts(blob):
    r = Reader(blob)
    mode_id, n = r.u8(), r.u8()
    return mode_id, {r.blob().decode(): r.blob() for _ in range(n)}


def _build(mode_id, parts):
    w = Writer().u8(mode_id).u8(len(parts))
    for alg, sig in parts.items():
        w.blob(alg.encode()).blob(sig)
    return w.getvalue()


# ------------------------------------------------------------------ function
def test_both_modes_verify_and_fast_is_small_and_quick(carol):
    vk, req = carol.sig_key.verify_key(), list(Policy.bootstrap().required_sig_algs())
    t = time.perf_counter()
    fast = carol.sig_key.sign(b"m", CTX, MODE_FAST)
    t_fast = time.perf_counter() - t
    normal = carol.sig_key.sign(b"m", CTX, MODE_NORMAL)
    assert vk.verify(b"m", fast, CTX, req) == MODE_FAST
    assert vk.verify(b"m", normal, CTX, req) == MODE_NORMAL
    assert len(fast) < 6_000 < 30_000 < len(normal)
    assert t_fast < 0.5


def test_object_reports_mode_and_require_normal(carol, dave):
    for mode in (MODE_FAST, MODE_NORMAL):
        blob = seal(b"hi", ToRecipient(dave.bundle()), sign_as=carol, signing=mode)
        pt, res = open_(blob, AsRecipient(dave), sender=carol.bundle())
        assert pt == b"hi" and res.sender_verified and res.signature_mode == mode
    fast = seal(b"hi", ToRecipient(dave.bundle()), sign_as=carol, signing=MODE_FAST)
    with pytest.raises(SignatureError):
        open_(fast, AsRecipient(dave), sender=carol.bundle(), min_signature=MODE_NORMAL)
    with pytest.raises(ValueError):
        seal(b"hi", ToRecipient(dave.bundle()), sign_as=carol, signing="turbo")


# ------------------------------------------------------------------ attacks
def test_normal_signature_cannot_be_stripped_into_fast(carol):
    """Remove SLH-DSA from a normal signature and relabel it fast: the other two
    components signed the word 'normal', so they no longer verify."""
    vk, req = carol.sig_key.verify_key(), Policy.bootstrap().required_sig_algs()
    _, parts = _parts(carol.sig_key.sign(b"m", CTX, MODE_NORMAL))
    del parts[ALG_SLHDSA]
    with pytest.raises(SignatureError):
        vk.verify(b"m", _build(2, parts), CTX, req)
    with pytest.raises(SignatureError):          # or keep the normal label: SLH-DSA is missing
        vk.verify(b"m", _build(1, parts), CTX, req)


def test_fast_signature_cannot_be_relabelled_or_padded(carol, dave):
    vk, req = carol.sig_key.verify_key(), Policy.bootstrap().required_sig_algs()
    _, fast = _parts(carol.sig_key.sign(b"m", CTX, MODE_FAST))
    with pytest.raises(SignatureError):
        vk.verify(b"m", _build(1, fast), CTX, req)        # claim normal
    _, normal = _parts(carol.sig_key.sign(b"m", CTX, MODE_NORMAL))
    with pytest.raises(SignatureError):                    # graft a real SLH-DSA sig on
        vk.verify(b"m", _build(1, {**fast, ALG_SLHDSA: normal[ALG_SLHDSA]}), CTX, req)
    with pytest.raises(SignatureError):                    # extra algorithm inside fast
        vk.verify(b"m", _build(2, {**fast, ALG_SLHDSA: normal[ALG_SLHDSA]}), CTX, req)
    with pytest.raises(SignatureError):
        vk.verify(b"m", _build(9, fast), CTX, req)         # unknown mode id


def test_policy_can_switch_fast_off_and_seal_escalates(carol, dave):
    authority = PolicyAuthority.generate()
    import json
    off = Policy(json.loads(authority.issue(1, fast_signatures=False))["body"])
    assert not off.fast_signatures_allowed()
    fast = seal(b"x", ToRecipient(dave.bundle()), sign_as=carol, signing=MODE_FAST)
    with pytest.raises(SignatureError):
        open_(fast, AsRecipient(dave, policy=off), sender=carol.bundle())
    # a sender under that policy asking for fast silently gets normal
    blob = seal(b"x", ToRecipient(dave.bundle(), policy=off), sign_as=carol, signing=MODE_FAST)
    _, res = open_(blob, AsRecipient(dave, policy=off), sender=carol.bundle())
    assert res.signature_mode == MODE_NORMAL


def test_revoking_either_fast_algorithm_disables_fast(carol, dave):
    import json
    authority = PolicyAuthority.generate()
    for alg in (ALG_ECDSA, ALG_MLDSA):
        p = Policy(json.loads(authority.issue(2, signatures={alg: "revoked"}))["body"])
        assert not p.fast_signatures_allowed()
        fast = seal(b"x", ToRecipient(dave.bundle()), sign_as=carol, signing=MODE_FAST)
        with pytest.raises(SignatureError):
            open_(fast, AsRecipient(dave, policy=p), sender=carol.bundle())
        # normal still works with the remaining algorithms
        normal = seal(b"x", ToRecipient(dave.bundle()), sign_as=carol)
        open_(normal, AsRecipient(dave, policy=p), sender=carol.bundle())


def test_key_bundles_and_policies_never_accept_fast(carol):
    from braid.encoding import canonical_json
    from braid.identity import BUNDLE_CONTEXT, PublicBundle
    b = carol.bundle()
    forged = PublicBundle(b.body, carol.sig_key.sign(canonical_json(b.body), BUNDLE_CONTEXT, MODE_FAST))
    with pytest.raises(SignatureError, match="normal-mode"):
        forged.verify(Policy.bootstrap())


# ------------------------------------------------------------------ SDK and API
@pytest.fixture(scope="module")
def pair(tmp_path_factory):
    root = tmp_path_factory.mktemp("modes")
    a, b = Braid.open(str(root / "a")), Braid.open(str(root / "b"))
    a.create_identity("ann", "ann-passphrase", tier="standard")
    b.create_identity("ben", "ben-passphrase", tier="standard")
    a.add_contact("ben", b.my_bundle(), b.identity_info()["fingerprint"])
    b.add_contact("ann", a.my_bundle(), a.identity_info()["fingerprint"])
    return a, b


def test_sdk_modes(pair):
    a, b = pair
    fast = a.encrypt_text("hello", to=["ben"], include_self=False, mode="fast")
    normal = a.encrypt_text("hello", to=["ben"], include_self=False, mode="normal")
    df, dn = b.decrypt(fast), b.decrypt(normal)
    assert (df.mode, df.verified, dn.mode, dn.verified) == ("fast", True, "normal", True)
    assert len(fast) < 12_000 < len(normal)     # armored, standard tier
    strict = Braid.from_identity(b._me(), require_normal=True)
    strict._contacts = dict(b._contacts)
    assert strict.decrypt(normal).verified
    with pytest.raises(SignatureError):
        strict.decrypt(fast)
    with pytest.raises(BraidError):
        a.encrypt_text("x", mode="turbo")
    quick = Braid.from_identity(a._me(), default_mode="fast")
    assert quick.decrypt(quick.encrypt_text("d")).mode == "fast"


def test_api_mode_option(tmp_path):
    srv = make_server(Braid.open(str(tmp_path / "ks"), default_mode="fast"), token="t" * 43,
                      idle_lock=0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        cl = BraidClient(srv.url, srv.token)
        cl.create_identity("eve", "eve-passphrase", tier="standard")
        assert cl.status()["default_mode"] == "fast"
        r = cl._json("POST", "/v1/encrypt", {"kind": "text", "text": "x"})
        assert r["info"]["signature_mode"] == "fast"
        assert cl.decrypt(r["armored"])["mode"] == "fast"
        r = cl._json("POST", "/v1/encrypt", {"kind": "text", "text": "x", "mode": "normal"})
        assert r["info"]["signature_mode"] == "normal" and cl.decrypt(r["armored"])["mode"] == "normal"
        with pytest.raises(BraidAPIError) as e:
            cl.encrypt_text("x", mode="turbo")
        assert e.value.status == 400
    finally:
        srv.shutdown()
        srv.server_close()
