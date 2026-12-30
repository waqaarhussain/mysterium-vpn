import grp
import json
import os
import re
import secrets
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from http.cookies import CookieError, SimpleCookie

from .common import ROOT, RUN, execute, write_file
from .picker import SESSION_AGE, SOCKET

PORT = 18443
LIFETIME = 600
TOKEN = re.compile(r"/([A-Za-z0-9_-]{32})\.mobileconfig")
DOWNLOADS = RUN / "downloads"


def context(cert, key=None):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(cert, key)
    return tls


def publish(profile, endpoint):
    if execute("systemctl", "is-active", "--quiet", "mvg-caddy.service", check=False).returncode:
        raise ValueError("Caddy HTTPS is not running.")
    execute("systemctl", "start", "mvg-download.service")
    DOWNLOADS.mkdir(mode=0o750, exist_ok=True, parents=True)
    group = grp.getgrnam("mvg-download").gr_gid
    os.chown(DOWNLOADS, 0, group)
    for item in DOWNLOADS.iterdir():
        if item.is_file() and item.stat().st_mtime + LIFETIME <= time.time():
            item.unlink(missing_ok=True)
    token = secrets.token_urlsafe(24)
    destination = DOWNLOADS / (token + ".mobileconfig")
    write_file(destination, profile.read_bytes(), 0o640)
    os.chown(destination, 0, group)
    return f"https://{endpoint}/{destination.name}"


def picker_request(message):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as control:
        control.settimeout(30)
        control.connect(str(SOCKET))
        control.sendall(message)
        with control.makefile("rb") as stream:
            return json.loads(stream.readline(131072))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        # Never write bearer URLs to logs.
        pass

    def do_HEAD(self):
        self.serve_profile(body=False)

    def do_GET(self):
        assets = {"/picker/": ("picker.html", "text/html"),
                  "/picker/style.css": ("picker.css", "text/css"),
                  "/picker/style-compact-v1.css": ("picker.css", "text/css"),
                  "/picker/app.js": ("picker.js", "text/javascript"),
                  "/picker/app-country-v2.js": ("picker.js", "text/javascript"),
                  "/picker/app-country-v3.js": ("picker.js", "text/javascript"),
                  "/picker/app-pairing-v4.js": ("picker.js", "text/javascript"),
                  "/picker/app-compact-v5.js": ("picker.js", "text/javascript"),
                  "/picker/app-password-v6.js": ("picker.js", "text/javascript"),
                  "/picker/app-device-access-v7.js": ("picker.js", "text/javascript")}
        if self.path == "/picker":
            self.send_response(303)
            self.send_header("Location", "/picker/")
            self.end_headers()
        elif self.path in assets:
            filename, media = assets[self.path]
            self.send_picker(200, Path(__file__).with_name(filename).read_bytes(), media)
        else:
            self.serve_profile(body=True)

    def send_picker(self, status, data, media="application/json", token=None):
        self.send_response(status)
        self.send_header("Content-Type", media + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; "
                         "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        if token is not None:
            self.send_header("Set-Cookie", f"__Secure-mvg_picker={token}; Max-Age={SESSION_AGE if token else 0}; "
                             "Path=/picker/; Secure; HttpOnly; SameSite=Strict")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        operation = self.path.removeprefix("/picker/api/")
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 2048 or self.headers.get_content_type() != "application/json":
                raise ValueError
            raw = self.rfile.read(size)
            if not self.path.startswith("/picker/api/") or operation not in {
                "login", "logout", "devices", "locations", "connect", "disconnect"
            }:
                self.send_picker(404, b'{"error":"Unknown picker action."}')
                return
            if self.headers.get("Origin") != "https://" + self.headers.get("Host", ""):
                self.send_picker(403, b'{"error":"Open the picker directly in your browser."}')
                return
            body = json.loads(raw)
            cookie = SimpleCookie(self.headers.get("Cookie", "")).get("__Secure-mvg_picker")
            token = cookie.value if cookie else None
            message = json.dumps([operation, token, body]).encode() + b"\n"
        except (CookieError, ValueError):
            self.send_picker(400, b'{"error":"Invalid request."}')
            return
        try:
            status, data = picker_request(message)
            token = data.pop("token", None)
            self.send_picker(status, json.dumps(data).encode(), token=token)
        except (OSError, ValueError):
            self.send_picker(503, b'{"error":"The VPS picker service is unavailable."}')


    def serve_profile(self, body):
        match = TOKEN.fullmatch(self.path)
        if not match:
            self.send_error(404)
            return
        path = self.server.directory / (match[1] + ".mobileconfig")
        try:
            with path.open("rb") as stream:
                if os.fstat(stream.fileno()).st_mtime + LIFETIME <= time.time():
                    self.send_error(404)
                    return
                data = stream.read()
        except FileNotFoundError:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/x-apple-aspen-config")
        self.send_header("Content-Disposition", 'attachment; filename="Mysterium-Gateway.mobileconfig"')
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if body:
            self.wfile.write(data)


class Server(ThreadingHTTPServer):
    def __init__(self, address, tls=None, directory=DOWNLOADS):
        self.tls = tls
        self.directory = directory
        self.workers = threading.BoundedSemaphore(16)
        super().__init__(address, Handler)

    def process_request(self, request, address):
        if not self.workers.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.workers.release()
            raise

    def process_request_thread(self, request, address):
        try:
            request.settimeout(5)
            if self.tls is None:
                self.finish_request(request, address)
            else:
                with self.tls.wrap_socket(request, server_side=True) as connection:
                    self.finish_request(connection, address)
        except OSError:
            pass
        finally:
            self.shutdown_request(request)
            self.workers.release()


def serve():
    # Public TLS terminates in Caddy. Never bind this HTTP service publicly.
    with Server(("127.0.0.1", PORT)) as server:
        server.serve_forever()
