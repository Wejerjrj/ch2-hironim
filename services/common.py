"""Small shared helpers: a tiny HTTP server (JSON or HTML), an HTTP client, and HS256 tokens.

Standard library only, so every image builds offline from python:3.12-slim.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def secret(name: str) -> str:
    """Read a secret from the file named in NAME_FILE (preferred) or from NAME."""
    path = os.environ.get(f"{name}_FILE")
    if path:
        with open(path) as f:
            return f.read().strip()
    return os.environ[name]


# ---------- server ----------

class Request:
    def __init__(self, handler: BaseHTTPRequestHandler, match: re.Match):
        self.headers = handler.headers
        self.params = match.groupdict()
        self.client = handler.client_address[0]      # caller's IP address
        n = int(handler.headers.get("Content-Length", "0") or 0)
        raw = handler.rfile.read(n) if n else b""
        try:
            self.json = json.loads(raw.decode() or "{}")
        except json.JSONDecodeError:
            self.json = {}

    def bearer(self) -> str:
        auth = self.headers.get("Authorization", "")
        return auth[7:] if auth.startswith("Bearer ") else ""


def serve(routes: list, port: int = 8000) -> None:
    """routes: list of (method, path_regex, function).
    function(req) -> (status, dict) for JSON, or (status, str) for an HTML page."""
    compiled = [(m, re.compile(p), f) for m, p, f in routes]

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep container logs quiet
            return

        def _handle(self, method: str):
            for m, rx, fn in compiled:
                match = rx.fullmatch(self.path.split("?")[0])
                if m == method and match:
                    code, obj = fn(Request(self, match))
                    break
            else:
                code, obj = 404, {"error": "not_found"}
            html = isinstance(obj, str)
            raw = obj.encode() if html else json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8" if html else "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):  # noqa: N802
            self._handle("GET")

        def do_POST(self):  # noqa: N802
            self._handle("POST")

    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


# ---------- client ----------

def call(method: str, url: str, body: dict | None = None, token: str = "", timeout: float = 3.0):
    """Returns (status, json). status 0 means the host could not be reached at all."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, _parse(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, _parse(err.read())
    except Exception as err:  # DNS failure, refused, timeout
        return 0, {"error": type(err).__name__}


def _parse(raw: bytes):
    try:
        return json.loads(raw.decode() or "{}")
    except json.JSONDecodeError:
        return {"raw": raw[:200].decode(errors="replace")}


# ---------- short-lived signed tokens (JWT, HS256) ----------

def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign_token(claims: dict, key: str) -> str:
    head = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _b64(json.dumps(claims).encode())
    sig = hmac.new(key.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{_b64(sig)}"


def read_claims(token: str) -> dict:
    """Decode WITHOUT checking the signature (anyone holding a token can do this)."""
    try:
        return json.loads(_unb64(token.split(".")[1]))
    except Exception:
        return {}


def verify_token(token: str, key: str, audience: str) -> dict | None:
    """Returns the claims if signature, audience and expiry are all good, else None."""
    try:
        head, body, sig = token.split(".")
        good = hmac.new(key.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(good, _unb64(sig)):
            return None
    except Exception:
        return None
    claims = read_claims(token)
    if claims.get("aud") != audience or claims.get("exp", 0) < time.time():
        return None
    return claims
