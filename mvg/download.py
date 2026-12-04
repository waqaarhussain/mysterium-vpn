import grp
import os
import re
import secrets
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .common import ROOT, RUN, execute, write_file

PORT = 8443
LIFETIME = 600
TOKEN = re.compile(r"/([A-Za-z0-9_-]{32})\.mobileconfig")
DOWNLOADS = RUN / "downloads"


def context(cert, key=None):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(cert, key)
    return tls


def configure(cert, key):
    tls_dir = ROOT / "tls"
    execute("openssl", "x509", "-noout", "-checkend", "0", "-in", cert)
    context(cert, key)
    bundle = Path(cert).read_bytes().rstrip() + b"\n" + Path(key).read_bytes()
    write_file(tls_dir / "https.pem", bundle)
    execute("systemctl", "restart", "mvg-download.service")


def publish(profile, endpoint):
    if not (ROOT / "tls" / "https.pem").is_file():
        raise ValueError("Configure a trusted HTTPS certificate first with sudo mvg tls FULLCHAIN KEY.")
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
    return f"https://{endpoint}:{PORT}/{destination.name}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        # Never write bearer URLs to logs.
        pass

    def do_HEAD(self):
        self.serve_profile(body=False)

    def do_GET(self):
        self.serve_profile(body=True)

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
    def __init__(self, address, tls, directory=DOWNLOADS):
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
            with self.tls.wrap_socket(request, server_side=True) as connection:
                self.finish_request(connection, address)
        except OSError:
            pass
        finally:
            self.shutdown_request(request)
            self.workers.release()


def serve():
    credentials = Path(os.environ["CREDENTIALS_DIRECTORY"])
    tls = context(credentials / "https")
    with Server(("0.0.0.0", PORT), tls) as server:
        server.serve_forever()
