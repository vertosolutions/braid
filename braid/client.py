"""Python client for the Braid REST API (stdlib only).

    from braid.client import BraidClient
    c = BraidClient.local()                 # finds the running `braid serve` on this machine
    c.unlock("passphrase")
    msg = c.encrypt_text("hi", to=["bob"])
    print(c.decrypt(msg)["text"])

Any language can do the same with plain HTTP; see the endpoint list in braid/server.py.
"""
from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request


class BraidAPIError(Exception):
    def __init__(self, status: int, kind: str, msg: str):
        super().__init__(f"{status} {kind}: {msg}")
        self.status, self.kind, self.msg = status, kind, msg


def _b64u(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


class BraidClient:
    def __init__(self, url: str, token: str, timeout: float = 120):
        self.url = url.rstrip("/")
        self.token = token
        self.timeout = timeout

    @classmethod
    def local(cls, keystore: str | None = None) -> "BraidClient":
        path = keystore or os.environ.get("BRAID_HOME") or os.path.join(os.path.expanduser("~"), ".braid")
        from .encoding import safe_json_loads
        from .server import local_url
        with open(os.path.join(path, "server.json"), "rb") as f:
            d = safe_json_loads(f.read())
        if not local_url(d.get("url")):
            raise ValueError("server.json does not point at a server on this machine")
        return cls(d["url"], d["token"])

    def _req(self, method: str, path: str, body: bytes | None = None, ctype: str | None = None,
             headers: dict | None = None):
        h = {"Authorization": f"Bearer {self.token}", **(headers or {})}
        if ctype:
            h["Content-Type"] = ctype
        req = urllib.request.Request(self.url + path, data=body, method=method, headers=h)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return r.read(), dict(r.headers)
        except urllib.error.HTTPError as e:
            try:
                d = json.loads(e.read())
            except ValueError:
                d = {"type": "HTTPError", "error": e.reason}
            raise BraidAPIError(e.code, d.get("type", ""), d.get("error", "")) from None

    def _json(self, method: str, path: str, obj=None):
        body = None if obj is None else json.dumps(obj).encode()
        data, _ = self._req(method, path, body, "application/json" if body is not None else None)
        return json.loads(data)

    # identity
    def status(self):
        return self._json("GET", "/v1/status")

    def create_identity(self, name: str, passphrase: str, tier: str = "high"):
        return self._json("POST", "/v1/identity", {"name": name, "passphrase": passphrase, "tier": tier})

    def unlock(self, passphrase: str):
        return self._json("POST", "/v1/unlock", {"passphrase": passphrase})

    def lock(self):
        return self._json("POST", "/v1/lock", {})

    def bundle(self) -> bytes:
        return self._req("GET", "/v1/identity/bundle")[0]

    # contacts
    def contacts(self):
        return self._json("GET", "/v1/contacts")["contacts"]

    def add_contact(self, name: str, bundle: bytes | str, fingerprint: str):
        if isinstance(bundle, bytes):
            bundle = bundle.decode()
        return self._json("POST", "/v1/contacts", {"name": name, "bundle": bundle, "fingerprint": fingerprint})

    def remove_contact(self, name: str):
        return self._json("DELETE", "/v1/contacts/" + urllib.parse.quote(name, safe=""))

    # data
    def encrypt_text(self, text: str, **opts) -> str:
        return self._json("POST", "/v1/encrypt", {"kind": "text", "text": text, **opts})["armored"]

    def encrypt_json(self, value, **opts) -> str:
        return self._json("POST", "/v1/encrypt", {"kind": "json", "json": value, **opts})["armored"]

    def encrypt_bytes(self, data: bytes, armor: bool = False, **opts):
        r = self._json("POST", "/v1/encrypt", {"kind": "bytes", "data_b64": base64.b64encode(data).decode(),
                                               "armor": armor, **opts})
        return r["armored"] if armor else base64.b64decode(r["data_b64"])

    def decrypt(self, message: str | bytes, passphrase: str | None = None) -> dict:
        body = {"passphrase": passphrase}
        if isinstance(message, str):
            body["armored"] = message
        else:
            body["data_b64"] = base64.b64encode(message).decode()
        r = self._json("POST", "/v1/decrypt", body)
        if "data_b64" in r:
            r["data"] = base64.b64decode(r.pop("data_b64"))
        return r

    def encrypt_file(self, in_path: str, out_path: str | None = None, **opts) -> str:
        with open(in_path, "rb") as f:
            data = f.read()
        opts.setdefault("name", os.path.basename(in_path))
        blob, _ = self._req("POST", "/v1/encrypt/file", data, "application/octet-stream",
                            {"X-Braid-Options": _b64u(opts)})
        out_path = out_path or in_path + ".brd"
        with open(out_path, "wb") as f:
            f.write(blob)
        return out_path

    def decrypt_file(self, in_path: str, out_dir: str, passphrase: str | None = None) -> dict:
        from .sdk import _unique, safe_filename
        with open(in_path, "rb") as f:
            data = f.read()
        body, headers = self._req("POST", "/v1/decrypt/file", data, "application/octet-stream",
                                  {"X-Braid-Options": _b64u({"passphrase": passphrase})})
        raw = headers.get("X-Braid-Info", "")
        info = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
        path = _unique(os.path.join(out_dir, safe_filename(info.get("name") or "decrypted")))
        with open(path, "wb") as f:
            f.write(body)
        info["path"] = path
        return info
