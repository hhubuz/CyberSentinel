"""Boshqaruv soketi (terminal konsoli uchun) va veb-panel."""

import json
import os
import secrets
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import __version__

WEB = Path(__file__).resolve().parent / "web"
FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/logo.png": ("logo.png", "image/png"),
}


class ControlServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """Faqat root o'qiy oladigan Unix soket. Har bir satr bitta JSON so'rov."""

    daemon_threads = True

    def __init__(self, path, engine, commands):
        path = Path(path)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.unlink(missing_ok=True)

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                while line := self.rfile.readline(4096):
                    try:
                        request = json.loads(line)
                        if "after" in request:
                            reply = {"events": engine.store.events(200, after=int(request["after"]))}
                        else:
                            ok, text = commands.run(str(request.get("cmd", "")))
                            reply = {"ok": ok, "text": text}
                    except (ValueError, AttributeError, TypeError):
                        reply = {"ok": False, "text": "So'rov noto'g'ri"}
                    self.wfile.write(json.dumps(reply).encode() + b"\n")

        old = os.umask(0o177)
        try:
            super().__init__(str(path), Handler)
        finally:
            os.umask(old)


def panel_token(state_dir):
    """Panel kaliti. Bir marta yaratiladi va faqat root o'qiy oladigan faylda turadi."""
    path = Path(state_dir) / "panel.token"
    if not path.exists():
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
            out.write(secrets.token_urlsafe(32))
    return path.read_text().strip()


def panel_server(port, engine, commands, token):
    """Panel faqat 127.0.0.1 da ochiladi. Masofadan kirish uchun SSH tunnel ishlatiladi."""
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class Handler(BaseHTTPRequestHandler):
        server_version = "CyberSentinel"
        sys_version = ""
        timeout = 15

        def log_message(self, *args):
            pass

        def reply(self, status, body, kind="application/json; charset=utf-8"):
            if not isinstance(body, bytes):
                body = json.dumps(body, ensure_ascii=False).encode()
            self.send_response(status)
            for name, value in {
                "Content-Type": kind,
                "Content-Length": str(len(body)),
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            }.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def allowed(self):
            # Host tekshiruvi DNS rebinding hujumidan, kalit esa begona sahifalardan himoya qiladi.
            if self.headers.get("Host") not in hosts:
                self.reply(403, {"error": "Host rad etildi"})
                return False
            return True

        def authorized(self):
            given = self.headers.get("Authorization", "").encode()
            if secrets.compare_digest(given, f"Bearer {token}".encode()):
                return True
            self.reply(401, {"error": "Kalit noto'g'ri"})
            return False

        def do_GET(self):
            if not self.allowed():
                return
            path, _, query = self.path.partition("?")
            if path in FILES:
                name, kind = FILES[path]
                self.reply(200, (WEB / name).read_bytes(), kind)
            elif path == "/api/state":
                if self.authorized():
                    after = query.removeprefix("after=")
                    state = engine.snapshot(int(after) if after.isdigit() and len(after) < 16 else 0)
                    self.reply(200, {**state, "version": __version__})
            else:
                self.reply(404, {"error": "Topilmadi"})

        def do_POST(self):
            if not self.allowed() or not self.authorized():
                return
            length = self.headers.get("Content-Length", "")
            if self.path != "/api/command" or not length.isdigit() or int(length) > 4096:
                self.reply(400, {"error": "So'rov noto'g'ri"})
                return
            try:
                line = json.loads(self.rfile.read(int(length)))["cmd"]
            except (ValueError, KeyError, TypeError):
                self.reply(400, {"error": "So'rov noto'g'ri"})
                return
            ok, text = commands.run(str(line))
            self.reply(200, {"ok": ok, "text": text})

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    return server


def serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
