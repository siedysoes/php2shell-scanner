#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Server mock HANYA untuk pengujian internal scanner (localhost).

Skenario:
  /index.php      -> PHP 8.1.2 (EOL, belum patch) via X-Powered-By  -> RENTAN by version
  /hidden.php     -> versi disembunyikan; body multipart besar memicu
                     HTTP 500 kosong (simulasi worker crash)          -> RENTAN by probe
  /patched.php    -> PHP 8.4.27 (sudah patch), tak ada crash         -> AMAN
"""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def _respond(self, status=200, body=b"OK", extra=None):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _route(self):
        path = self.path.split("?")[0]
        length = int(self.headers.get("Content-Length", 0) or 0)
        is_probe = self.command == "POST" and length > 1_000_000

        if path == "/hidden.php":
            # Worker "crash" saat parse body besar -> 500 kosong
            if is_probe:
                return self._respond(500, b"")
            return self._respond(200, b"<html><body>app</body></html>")

        if path == "/patched.php":
            return self._respond(
                200, b"<html><body>ok</body></html>",
                {"X-Powered-By": "PHP/8.4.27"},
            )

        # Default: /index.php -> versi lama belum patch
        return self._respond(
            200, b"<html><body>app</body></html>",
            {"X-Powered-By": "PHP/8.1.2"},
        )

    def do_GET(self):
        self._route()

    def do_POST(self):
        self._route()

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
