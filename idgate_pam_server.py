#!/usr/bin/env python3
"""molcajete6072-idgate PAM authentication & token issuer."""

import argparse
import hashlib
import hmac
import json
import os
import secrets
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from auth_pam import authenticate_pam

SECRET = os.environ.get("IDGATE_SECRET", secrets.token_hex(32)).encode("utf-8")


def issue_token(username: str, ttl: int = 3600) -> str:
    exp = int(time.time()) + ttl
    payload = f"{username}:{exp}"
    sig = hmac.new(SECRET, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


class IdGateHandler(BaseHTTPRequestHandler):
    bypass_auth = False

    def do_POST(self):
        if self.path != "/auth/login":
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        username = body.get("username", "")
        password = body.get("password", "")
        if self.bypass_auth or authenticate_pam(username, password):
            tok = issue_token(username or "guest")
            resp = json.dumps({"ok": True, "token": tok, "username": username or "guest"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)
            return
        resp = json.dumps({"ok": False, "error": "PAM authentication failed"}).encode("utf-8")
        self.send_response(401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)


def main():
    p = argparse.ArgumentParser(description="molcajete6072-idgate PAM server")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8081)
    p.add_argument("--bypass", action="store_true", default=False)
    args = p.parse_args()
    IdGateHandler.bypass_auth = args.bypass
    print(f"[idgate] Listening on http://{args.host}:{args.port} (bypass={args.bypass})")
    HTTPServer((args.host, args.port), IdGateHandler).serve_forever()


if __name__ == "__main__":
    main()
