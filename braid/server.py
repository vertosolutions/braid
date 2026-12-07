"""Local REST API + GUI host for the Braid SDK.

Security model (it holds an unlocked identity, so it is treated as sensitive):
- binds 127.0.0.1 by default;
- every /v1 call needs `Authorization: Bearer <token>` (random per start unless
  BRAID_API_TOKEN is set). The GUI receives the token in the URL *fragment*,
  which browsers never send to servers or put in Referer headers;
- the Host header must be one of ours (blocks DNS-rebinding);
- a cross-origin `Origin` header is refused and no CORS headers are ever sent
  (blocks other websites from driving the API through your browser);
- strict Content-Security-Policy, no caching, request size cap, idle auto-lock;
- socket timeouts and a cap on concurrent requests (no slow-connection exhaustion);
- one shared slowdown for every endpoint that checks your passphrase;
- passphrases and plaintext are never logged.

Endpoints (JSON unless noted):
  GET    /v1/status
  POST   /v1/identity            {name, passphrase, tier?}
  POST   /v1/unlock              {passphrase}
  POST   /v1/lock
  POST   /v1/passphrase          {old, new}
  GET    /v1/identity/bundle     -> bundle (JSON document)
  GET    /v1/contacts
  POST   /v1/contacts            {name, bundle, fingerprint}
  DELETE /v1/contacts/<name>
  POST   /v1/encrypt             {kind: text|json|bytes, text|json|data_b64, to?, include_self?,
                                  passphrase?, sign?, mode?: normal|fast, armor?, name?}
  POST   /v1/decrypt             {armored | data_b64, passphrase?}
  POST   /v1/encrypt/file        raw body; options in X-Braid-Options (base64url JSON)
  POST   /v1/decrypt/file        raw body; X-Braid-Options {passphrase?}; returns raw plaintext,
                                 metadata in X-Braid-Info (base64url JSON)
"""
from __future__ import annotations

import base64
import binascii
import hmac
import io
import json
import os
import secrets
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .encoding import safe_json_loads
from .errors import AuthenticationError, BraidError, PolicyError
from .fsutil import private_dir, write_private
from . import container as C
from .sdk import MODES, Braid, LockedError, armor, safe_filename, to_blob

GUI_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gui")
STATIC = {"/": ("index.html", "text/html; charset=utf-8"),
          "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/app.css": ("app.css", "text/css; charset=utf-8")}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
DEFAULT_MAX_BODY = 512 * 1024 * 1024
DEFAULT_IDLE_LOCK = 15 * 60
MAX_CONCURRENT = 16
MIN_TOKEN_LEN = 32
LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")


def _disposition(name: str) -> str:
    """Content-Disposition that survives any file name (RFC 6266 / RFC 5987).
    HTTP headers are Latin-1; a raw 'отчёт.pdf' used to break the response."""
    fallback = "".join(ch if 32 <= ord(ch) < 127 and ch not in '"\\%;' else "_" for ch in name)
    return (f'attachment; filename="{fallback or "file"}"; '
            f"filename*=UTF-8''{urllib.parse.quote(name, safe='')}")


def _enc_info(blob: bytes, mode: str | None) -> dict:
    info = C.inspect(blob)
    info["signature_mode"] = mode
    info["size"] = len(blob)
    return info


def _b64u_json(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def _from_b64u_json(s: str):
    try:
        obj = safe_json_loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))
    except (ValueError, binascii.Error, BraidError) as e:
        raise BraidError("bad X-Braid-Options header") from e
    if not isinstance(obj, dict):
        raise BraidError("bad X-Braid-Options header")
    return obj


_REQUIRED = object()


def _field(obj: dict, key: str, kind=str, default=_REQUIRED):
    """Typed access to request fields: wrong types are a 400, never a crash."""
    v = obj.get(key, default)
    if v is _REQUIRED:
        raise HTTPError(400, f"missing field '{key}'")
    if v is None and default is None:
        return None
    if not isinstance(v, kind) or (kind is not bool and isinstance(v, bool)):
        names = kind.__name__ if isinstance(kind, type) else "/".join(k.__name__ for k in kind)
        raise HTTPError(400, f"field '{key}' must be {names}")
    return v


class HTTPError(Exception):
    def __init__(self, status: int, msg: str):
        super().__init__(msg)
        self.status = status


class BraidHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows SO_REUSEADDR lets a second server bind the same port, and
    # requests then land on either one at random. Claim the port exclusively.
    allow_reuse_address = sys.platform != "win32"

    def server_bind(self):
        if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def process_request(self, request, client_address):
        # Bounded concurrency: past the cap, refuse instead of spawning threads forever.
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def check_passphrase(self, fn):
        """Run something that verifies the user's passphrase, one at a time,
        slowing down after repeated failures. Shared by every such endpoint, so
        parallel requests or a second endpoint cannot bypass it."""
        with self._auth_lock:
            if self.unlock_failures >= 5:
                time.sleep(min(2 ** (self.unlock_failures - 5), 30))
            try:
                out = fn()
            except AuthenticationError:
                self.unlock_failures += 1
                raise AuthenticationError("wrong passphrase") from None
            self.unlock_failures = 0
            return out

    def __init__(self, addr, sdk: Braid, token: str, max_body: int = DEFAULT_MAX_BODY,
                 idle_lock: int = DEFAULT_IDLE_LOCK, extra_hosts: list[str] | None = None):
        if len(token) < MIN_TOKEN_LEN:
            raise ValueError(f"API token must be at least {MIN_TOKEN_LEN} characters")
        self._slots = threading.BoundedSemaphore(MAX_CONCURRENT)
        self._auth_lock = threading.Lock()
        super().__init__(addr, Handler)
        self.sdk = sdk
        self.token = token
        self.max_body = max_body
        self.idle_lock = idle_lock
        self.last_used = time.time()
        port = self.server_address[1]
        names = {"127.0.0.1", "localhost", "[::1]", *(extra_hosts or [])}
        self.allowed_hosts = {f"{h}:{port}" for h in names}
        self.allowed_origins = {f"http://{h}" for h in self.allowed_hosts}
        self.unlock_failures = 0
        threading.Thread(target=self._idle_watch, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"

    def _idle_watch(self) -> None:
        while True:
            time.sleep(5)
            if self.idle_lock and self.sdk.unlocked and time.time() - self.last_used > self.idle_lock:
                self.sdk.lock()


class Handler(BaseHTTPRequestHandler):
    server: BraidHTTPServer
    server_version = "Braid"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 60          # seconds per socket operation: idle/slow connections are dropped

    def log_message(self, fmt, *args):  # never log request contents
        if os.environ.get("BRAID_HTTP_LOG"):
            sys.stderr.write("%s %s\n" % (self.command, self.path.split("?")[0]))

    # ---- plumbing
    def _headers(self, status: int, ctype: str, length: int, extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", CSP)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()

    def _json(self, status: int, obj) -> None:
        body = json.dumps(obj).encode()
        self._headers(status, "application/json", len(body))
        self.wfile.write(body)

    def _check_origin(self) -> None:
        host = self.headers.get("Host", "")
        if host not in self.server.allowed_hosts:
            raise HTTPError(403, "unexpected Host header")
        origin = self.headers.get("Origin")
        if origin is not None and origin not in self.server.allowed_origins:
            raise HTTPError(403, "cross-origin request refused")
        site = self.headers.get("Sec-Fetch-Site")
        if site is not None and site not in ("same-origin", "none"):
            raise HTTPError(403, "cross-site request refused")

    def _check_auth(self) -> None:
        auth = self.headers.get("Authorization", "")
        tok = auth[7:] if auth.startswith("Bearer ") else ""
        if not hmac.compare_digest(tok.encode(), self.server.token.encode()):
            raise HTTPError(401, "missing or wrong API token")
        self.server.last_used = time.time()

    def _body(self) -> bytes:
        if self.headers.get("Transfer-Encoding"):
            raise HTTPError(411, "send Content-Length, not chunked")
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise HTTPError(400, "bad Content-Length") from None
        if n < 0 or n > self.server.max_body:
            raise HTTPError(413, f"body larger than {self.server.max_body} bytes")
        data = self.rfile.read(n)
        if len(data) != n:
            raise HTTPError(400, "short body")
        return data

    def _json_body(self) -> dict:
        if not self.headers.get("Content-Type", "").startswith("application/json"):
            raise HTTPError(415, "Content-Type must be application/json")
        try:
            obj = safe_json_loads(self._body() or b"{}")
        except BraidError:
            raise HTTPError(400, "invalid JSON") from None
        if not isinstance(obj, dict):
            raise HTTPError(400, "JSON object expected")
        return obj

    def _options(self) -> dict:
        h = self.headers.get("X-Braid-Options")
        return _from_b64u_json(h) if h else {}

    def _dispatch(self, method: str) -> None:
        try:
            self._check_origin()
            path = urllib.parse.urlsplit(self.path).path
            if method == "GET" and path in STATIC:
                fname, ctype = STATIC[path]
                with open(os.path.join(GUI_DIR, fname), "rb") as f:
                    body = f.read()
                self._headers(200, ctype, len(body))
                self.wfile.write(body)
                return
            if not path.startswith("/v1/"):
                raise HTTPError(404, "not found")
            self._check_auth()
            route = getattr(self, f"r_{method}_{path[4:].split('/')[0].replace('-', '_')}", None)
            if route is None:
                raise HTTPError(404, "not found")
            route(path[4:])
        except HTTPError as e:
            self._json(e.status, {"error": str(e), "type": "HTTPError"})
        except LockedError as e:
            self._json(423, {"error": str(e), "type": "LockedError"})
        except (AuthenticationError, PolicyError, BraidError) as e:
            self._json(400, {"error": str(e) or type(e).__name__, "type": type(e).__name__})
        except (KeyError, TypeError, ValueError) as e:
            self._json(400, {"error": f"bad request: {e}", "type": "BadRequest"})
        except Exception as e:  # noqa: BLE001
            if os.environ.get("BRAID_HTTP_LOG"):        # type only: never request contents
                sys.stderr.write(f"internal error: {type(e).__name__}\n")
            self._json(500, {"error": "internal error", "type": "InternalError"})

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_DELETE(self):
        self._dispatch("DELETE")

    # ---- routes
    @property
    def sdk(self) -> Braid:
        return self.server.sdk

    def r_GET_status(self, _):
        s = {"has_identity": self.sdk.has_identity, "unlocked": self.sdk.unlocked,
             "idle_lock_seconds": self.server.idle_lock, "default_mode": self.sdk.default_mode,
             "modes": list(MODES)}
        if self.sdk.unlocked:
            s["identity"] = self.sdk.identity_info()
        self._json(200, s)

    def r_POST_identity(self, _):
        b = self._json_body()
        self._json(200, self.sdk.create_identity(_field(b, "name"), _field(b, "passphrase"),
                                                 _field(b, "tier", str, "high")))

    def r_POST_unlock(self, _):
        b = self._json_body()
        pw = _field(b, "passphrase")
        self._json(200, self.server.check_passphrase(lambda: self.sdk.unlock(pw)))

    def r_POST_lock(self, _):
        self.sdk.lock()
        self._json(200, {"unlocked": False})

    def r_POST_passphrase(self, _):
        b = self._json_body()
        old, new = _field(b, "old"), _field(b, "new")
        self.server.check_passphrase(lambda: self.sdk.change_passphrase(old, new))
        self._json(200, {"ok": True})

    def r_GET_identity(self, path):
        if path != "identity/bundle":
            raise HTTPError(404, "not found")
        body = self.sdk.my_bundle()
        self._headers(200, "application/json", len(body))
        self.wfile.write(body)

    def r_GET_contacts(self, _):
        self._json(200, {"contacts": self.sdk.contacts()})

    def r_POST_contacts(self, _):
        b = self._json_body()
        bundle = _field(b, "bundle", (str, dict))
        if isinstance(bundle, dict):
            bundle = json.dumps(bundle)
        self._json(200, self.sdk.add_contact(_field(b, "name"), bundle, _field(b, "fingerprint")))

    def r_DELETE_contacts(self, path):
        name = urllib.parse.unquote(path[len("contacts/"):])
        self.sdk.remove_contact(name)
        self._json(200, {"removed": name})

    def _enc_kw(self, o: dict) -> dict:
        to = o.get("to") or []
        if not isinstance(to, list) or not all(isinstance(t, str) for t in to):
            raise HTTPError(400, "'to' must be a list of contact names")
        mode = _field(o, "mode", str, None)
        if mode is not None and mode not in MODES:
            raise HTTPError(400, "mode must be 'normal' or 'fast'")
        return {"to": to, "include_self": _field(o, "include_self", bool, True),
                "passphrase": _field(o, "passphrase", str, None) or None,
                "sign": _field(o, "sign", bool, True),
                "tier": _field(o, "tier", str, None), "mode": mode}

    def r_POST_encrypt(self, path):
        if path == "encrypt/file":
            o = self._options()
            data = self._body()
            name = safe_filename(_field(o, "name", str, None) or "file")
            out = io.BytesIO()
            used = self.sdk.encrypt_stream(io.BytesIO(data), out, kind="file", name=name,
                                           mime=_field(o, "mime", str, None), **self._enc_kw(o))
            body = out.getvalue()
            self._headers(200, "application/octet-stream", len(body), {
                "Content-Disposition": _disposition(name + ".brd"),
                "X-Braid-Info": _b64u_json(_enc_info(body, used))})
            self.wfile.write(body)
            return
        if path != "encrypt":
            raise HTTPError(404, "not found")
        b = self._json_body()
        kind = _field(b, "kind", str, "text")
        if kind == "text":
            data = _field(b, "text").encode("utf-8")
        elif kind == "json":
            if "json" not in b:
                raise HTTPError(400, "missing field 'json'")
            data = json.dumps(b["json"], sort_keys=True, separators=(",", ":")).encode()
        elif kind in ("bytes", "file"):
            data = base64.b64decode(_field(b, "data_b64"), validate=True)
        else:
            raise HTTPError(400, "kind must be text, json, bytes or file")
        armor_out = _field(b, "armor", bool, True)
        out = io.BytesIO()
        used = self.sdk.encrypt_stream(io.BytesIO(data), out, kind=kind,
                                       name=_field(b, "name", str, None), **self._enc_kw(b))
        blob = out.getvalue()
        info = _enc_info(blob, used)
        if armor_out:
            self._json(200, {"armored": armor(blob), "info": info})
        else:
            self._json(200, {"data_b64": base64.b64encode(blob).decode(), "info": info})

    def r_POST_decrypt(self, path):
        if path == "decrypt/file":
            o = self._options()
            data = to_blob(self._body())
            d, sink = self.sdk.decrypt_stream(io.BytesIO(data),
                                              passphrase=_field(o, "passphrase", str, None))
            body = sink.body.getvalue()
            name = safe_filename(d.name or "decrypted")
            self._headers(200, "application/octet-stream", len(body), {
                "Content-Disposition": _disposition(name),
                "X-Braid-Info": _b64u_json(d.info())})
            self.wfile.write(body)
            return
        if path != "decrypt":
            raise HTTPError(404, "not found")
        b = self._json_body()
        armored = _field(b, "armored", str, None)
        src = armored if armored else base64.b64decode(_field(b, "data_b64"), validate=True)
        d = self.sdk.decrypt(src, passphrase=_field(b, "passphrase", str, None) or None)
        out = d.info()
        if d.kind == "text":
            out["text"] = d.text
        elif d.kind == "json":
            out["json"] = d.json
        else:
            out["data_b64"] = base64.b64encode(d.data).decode()
        self._json(200, out)


def make_server(sdk: Braid, host: str = "127.0.0.1", port: int = 0, token: str | None = None,
                **kw) -> BraidHTTPServer:
    token = token or os.environ.get("BRAID_API_TOKEN") or secrets.token_urlsafe(32)
    return BraidHTTPServer((host, port), sdk, token, **kw)


def write_discovery(srv: BraidHTTPServer, keystore_path: str) -> str:
    """So local scripts can find the running server: <keystore>/server.json."""
    private_dir(keystore_path)
    p = os.path.join(keystore_path, "server.json")
    write_private(p, json.dumps({"url": srv.url, "token": srv.token, "pid": os.getpid()}).encode())
    return p


def local_url(url) -> bool:
    """Only ever talk to (or open a browser at) a server on this machine."""
    try:
        u = urllib.parse.urlsplit(url)
        return u.scheme == "http" and u.hostname in LOCAL_HOSTS and u.port is not None
    except (ValueError, TypeError, AttributeError):
        return False


def find_running(keystore_path: str, timeout: float = 2.0) -> dict | None:
    """The server already running for this keystore, if its discovery file is
    current and it accepts the token in it."""
    try:
        with open(os.path.join(keystore_path, "server.json"), "rb") as f:
            info = safe_json_loads(f.read())
        if not local_url(info["url"]):
            return None
        req = urllib.request.Request(info["url"] + "/v1/status",
                                     headers={"Authorization": "Bearer " + info["token"]})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return info if r.status == 200 else None
    except (OSError, ValueError, KeyError, TypeError, BraidError, urllib.error.URLError):
        return None


def serve(keystore: str | None = None, host: str = "127.0.0.1", port: int = 0,
          open_browser: bool = True, idle_lock: int = DEFAULT_IDLE_LOCK,
          default_mode: str = "normal") -> None:
    sdk = Braid.open(keystore, default_mode=default_mode)
    running = find_running(sdk.keystore.path)
    if running:
        gui = f"{running['url']}/#token={running['token']}"
        print(f"Braid is already running for this keystore on {running['url']} "
              f"(process {running.get('pid')}).")
        print(f"GUI: {gui}", flush=True)
        if open_browser:
            webbrowser.open(gui)
        return
    if host not in ("127.0.0.1", "localhost", "::1"):
        print("WARNING: listening beyond this machine. Put it behind TLS and a firewall.",
              file=sys.stderr)
    extra = [host] if host not in ("127.0.0.1", "localhost") else None
    try:
        srv = make_server(sdk, host, port, idle_lock=idle_lock, extra_hosts=extra)
    except OSError:
        if not port:
            raise
        print(f"Port {port} is in use by another program; using a free port instead.",
              file=sys.stderr)
        srv = make_server(sdk, host, 0, idle_lock=idle_lock, extra_hosts=extra)
    disc = write_discovery(srv, sdk.keystore.path)
    gui = f"{srv.url}/#token={srv.token}"
    print(f"Braid API on {srv.url}  (keystore: {sdk.keystore.path})")
    print(f"GUI: {gui}")
    print(f"API token written to {disc}", flush=True)
    if open_browser:
        webbrowser.open(gui)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        sdk.lock()
        srv.server_close()
        try:
            os.remove(disc)
        except OSError:
            pass
