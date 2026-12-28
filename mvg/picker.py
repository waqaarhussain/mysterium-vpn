"""Local control service for the HTTPS location picker."""
import grp
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import socketserver
import subprocess
import threading
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from getpass import getpass

from . import network
from .common import ROOT, RUN, SLOTS, IP_TYPE, execute, load_state, locked, save_state, write_file

SOCKET = RUN / "picker.sock"
SESSION_AGE = 90 * 86400
TOKEN = re.compile(r"[A-Za-z0-9_-]{32}")


def settings():
    return json.loads((ROOT / "picker.json").read_text())


def save(config):
    write_file(ROOT / "picker.json", json.dumps(config))


def digest(secret):
    return hashlib.sha256(secret.encode()).hexdigest()


def password_hash(password, salt):
    return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1).hex()


def command(*args, check=True):
    return execute("systemctl", *args, check=check, capture=True, timeout=95)


def setup():
    state = load_state()
    if command("is-active", "--quiet", "mvg-caddy.service", check=False).returncode:
        raise ValueError("Caddy HTTPS is not running. Check sudo systemctl status mvg-caddy.")
    if not (ROOT / "picker.json").exists():
        addresses = {item[4][0] for item in socket.getaddrinfo(state["endpoint"], None, socket.AF_INET)}
        if len(addresses) != 1:
            raise ValueError("The picker requires one stable public IPv4 address.")
        address = addresses.pop()
        if not ipaddress.IPv4Address(address).is_global:
            raise ValueError("The picker requires a public IPv4 address.")
        pin = getpass("Admin PIN or password: ")
        if len(pin) < 4 or len(pin) > 128 or pin != getpass("Confirm admin PIN or password: "):
            raise ValueError("Enter matching values of 4 to 128 characters.")
        salt = secrets.token_hex(16)
        with locked(ROOT / "picker.lock"):
            save(dict(address=address, salt=salt, pin=password_hash(pin, salt), invites={}, sessions={}))
    print("Approve the Mysterium catalogue connection in your browser. It only requests location lists.", flush=True)
    with locked(ROOT / "catalog.lock"):
        network.cli(1, "auth", timeout=330, state_slot="catalog")
    command("enable", "--now", "mvg-picker.service", "mvg-picker-catalog.timer")
    command("restart", "mvg-download.service")
    print_invite("admin", state)


def device_admin_enabled(owner):
    return bool(settings().get("trusted_devices", {}).get(owner))


def set_device_admin(owner, enabled):
    if owner == "admin":
        raise ValueError("Choose a registered device.")
    with locked(ROOT / "picker.lock"):
        config = settings()
        trusted = config.setdefault("trusted_devices", {})
        if enabled:
            # A generation grants PIN-free admin only to newly paired browsers.
            # Disabling and re-enabling cannot revive historical grants.
            if owner not in trusted:
                trusted[owner] = secrets.token_urlsafe(24)
        else:
            trusted.pop(owner, None)
        save(config)


def revoke(owner):
    with locked(ROOT / "picker.lock"):
        config = settings()
        for group in ("invites", "sessions"):
            config[group] = {key: item for key, item in config[group].items()
                             if item["owner"] != owner}
        save(config)


def print_invite(owner, state):
    code = secrets.token_urlsafe(24)
    with locked(ROOT / "picker.lock"):
        config = settings()
        now = time.time()
        config["invites"] = {key: value for key, value in config["invites"].items()
                             if value["expires"] > now}
        grant = config.get("trusted_devices", {}).get(owner) if owner != "admin" else None
        invite = dict(owner=owner, expires=now + 900)
        if grant:
            invite["admin_grant"] = grant
        config["invites"][digest(code)] = invite
        save(config)
    url = f"https://{state['endpoint']}/picker/"
    if owner == "admin":
        print(f"Admin picker: {url}")
        print(f"One-time admin pairing code (15 minutes): {code}")
    else:
        if grant:
            print("WARNING: This trusted admin device link grants access to every device without a PIN.")
        print(f"Private device link (pair within 15 minutes): {url}#pair={code}")


def country_entries(listing):
    """Parse the official CLI's one- or two-column English country table."""
    entries = {}
    for line in listing.splitlines():
        for code, name in re.findall(r"(?:^| {4,})([A-Z]{2}) {2,}(.+?)(?= {4,}[A-Z]{2} {2,}|$)", line):
            entries[code] = name.strip()
    def sort_key(code):
        name = unicodedata.normalize("NFKD", entries[code])
        return "".join(c for c in name if not unicodedata.combining(c)).casefold(), code
    return {code: entries[code] for code in sorted(entries, key=sort_key)}


def catalog(kind, country="", fresh=False):
    if kind != IP_TYPE or not isinstance(country, str) or (country and not re.fullmatch(r"[A-Z]{2}", country)):
        raise ValueError("Choose an available residential country.")
    # Older tabs may request cities. Return no options and never query them.
    if country:
        return {"values": [], "updated": int(time.time())}
    with locked(ROOT / "catalog.lock"):
        path = ROOT / "catalog.json"
        cache = json.loads(path.read_text()) if path.exists() else {}
        key = f"{kind}/"
        existing = cache.get(key)
        if (not fresh and existing and existing.get("format") == 2
                and time.time() - existing["updated"] < 3600):
            return existing
        result = network.cli(1, "countries", "--ip-type", kind, capture=True, timeout=12, state_slot="catalog")
        listing = result.stdout.partition("\n\n")[2]
        if "CODE" not in listing and "Available countries (0)" not in result.stdout:
            raise ValueError("Mysterium returned an unreadable country list.")
        # The previous parser handled country codes reliably, so retain all
        # codes even if an upstream change prevents extracting a display name.
        entries = country_entries(listing)
        codes = set(re.findall(r"(?:^| {4,})([A-Z]{2}) {2,}", listing, re.MULTILINE))
        values = list(entries) + sorted(codes - entries.keys())
        record = {"format": 2, "values": values, "updated": int(time.time())}
        write_file(path, json.dumps({key: record}))
        return record


def refresh():
    try:
        catalog(IP_TYPE, fresh=True)
    except (OSError, ValueError, subprocess.SubprocessError):
        print("Mysterium residential country catalogue refresh failed.", flush=True)


def paired_slots(state):
    return {location["owner"]: slot for slot, location in state["locations"].items()
            if "owner" in location and slot.isdigit() and int(slot) in SLOTS}


class Control:
    def __init__(self):
        self.jobs = {}
        self.guard = threading.Lock()
        self.pool = ThreadPoolExecutor(max_workers=2)

    def authenticate(self, token, operation, body):
        now = time.time()
        with locked(ROOT / "picker.lock"):
            config = settings()
            if operation == "pair":
                code = body.get("code")
                if not isinstance(code, str) or not TOKEN.fullmatch(code):
                    raise PermissionError("Invalid or expired pairing code.")
                invite = config["invites"].get(digest(code))
                if not invite or invite["expires"] <= now:
                    raise PermissionError("Invalid or expired pairing code.")
                if body.get("admin_only") is True and invite["owner"] != "admin":
                    raise PermissionError("Use the admin pairing code generated by sudo mvg picker-admin.")
                del config["invites"][digest(code)]
                # Each invite is one-time, but every browser gets its own session.
                # Rotate only the cookie being replaced, never other browsers.
                old_key = digest(token) if isinstance(token, str) and TOKEN.fullmatch(token) else None
                config["sessions"] = {key: item for key, item in config["sessions"].items()
                                      if item["expires"] > now and key != old_key}
                token = secrets.token_urlsafe(24)
                session = dict(owner=invite["owner"], expires=now + SESSION_AGE)
                if invite.get("admin_grant"):
                    session["admin_grant"] = invite["admin_grant"]
                config["sessions"][digest(token)] = session
                save(config)
                return invite["owner"], False, token, False
            if not isinstance(token, str) or not TOKEN.fullmatch(token):
                raise PermissionError("Pair this browser first.")
            session = config["sessions"].get(digest(token))
            if not session or session["expires"] <= now:
                raise PermissionError("Pair this browser first.")
            owner = session["owner"]
            grant = config.get("trusted_devices", {}).get(owner)
            trusted = bool(owner != "admin" and grant and session.get("admin_grant") == grant)
            if operation == "admin" and not trusted:
                if owner != "admin":
                    raise PermissionError("Pair the admin browser from the VPS first.")
                if now < config.get("pin_retry", 0):
                    raise PermissionError("Too many PIN attempts. Try again in five minutes.")
                if not isinstance(body.get("pin"), str) or len(body["pin"]) > 128:
                    raise PermissionError("Invalid admin PIN.")
                if not hmac.compare_digest(password_hash(body["pin"], config["salt"]), config["pin"]):
                    attempts = config.get("pin_attempts", 0) + 1
                    config["pin_attempts"] = attempts % 5
                    if attempts >= 5:
                        config["pin_retry"] = now + 300
                    save(config)
                    raise PermissionError("Invalid admin PIN.")
                session["admin_until"] = now + 900
                config["pin_attempts"] = 0
                save(config)
            elevated = trusted or (owner == "admin" and session.get("admin_until", 0) > now)
            return owner, elevated, None, owner == "admin" or trusted

    def handle(self, operation, token, body):
        owner, elevated, new_token, admin_paired = self.authenticate(token, operation, body)
        if new_token:
            return {"token": new_token}
        if operation == "admin":
            return {"admin": elevated}
        state = load_state()
        slots = paired_slots(state)
        if owner != "admin" and owner not in slots:
            elevated = admin_paired = False
        if elevated:
            authorized = slots
        else:
            authorized = {owner: slots[owner]} if owner in slots else {}
        if operation == "devices":
            devices = [self.device(state, device, slot) for device, slot in authorized.items()]
            if elevated:
                devices.extend({"id": device, "name": name, "needs_setup": True}
                               for device, name in state["clients"].items() if device not in slots)
            return {"admin": elevated, "admin_paired": admin_paired, "devices": devices}
        if not authorized:
            raise PermissionError("Unlock Admin or pair a device first.")
        if operation == "locations":
            return catalog(body.get("type", IP_TYPE), body.get("country", ""))
        if operation in ("connect", "disconnect"):
            device = body.get("device")
            if not isinstance(device, str) or device not in authorized:
                raise PermissionError("This browser cannot control that device.")
            if operation == "connect" and body.get("type", IP_TYPE) != IP_TYPE:
                raise ValueError("Only residential exits are supported.")
            slot = authorized[device]
            with self.guard:
                if self.jobs.get(slot, {}).get("busy"):
                    raise ValueError("This device already has a change in progress.")
                self.jobs[slot] = {"busy": True}
            self.pool.submit(self.change, device, slot, operation, body)
            return {"accepted": True}
        raise ValueError("Unknown picker action.")

    def device(self, state, device, slot):
        location = state["locations"][slot]
        unit = f"mvg-location@{slot}.service"
        active = command("is-active", "--quiet", unit, check=False).returncode == 0
        path = RUN / f"picker-exit-{slot}"
        address = ""
        if active:
            try:
                if time.time() - path.stat().st_mtime < 35:
                    address = str(ipaddress.IPv4Address(path.read_text().strip()))
            except (FileNotFoundError, ValueError):
                pass
        with self.guard:
            job = dict(self.jobs.get(slot, {}))
        return {"id": device, "name": state["clients"][device], "active": active, "live": bool(address), "exit": address,
                "target": {"type": IP_TYPE, "country": location["country"], "city": ""}, **job}

    def change(self, device, slot, operation, body):
        message = ""
        try:
            if operation == "connect":
                kind = body.get("type", IP_TYPE)
                if kind != IP_TYPE:
                    raise ValueError("Only residential exits are supported.")
                country = body.get("country")
                if not isinstance(country, str) or not re.fullmatch(r"[A-Z]{2}", country):
                    raise ValueError("Choose a country from the current list.")
                if country not in catalog(kind, fresh=True)["values"]:
                    raise ValueError("That country is no longer available.")
            unit = f"mvg-location@{slot}.service"
            with locked(ROOT / "admin.lock"):
                if command("is-active", "--quiet", "mvg-gateway.service", check=False).returncode:
                    raise ValueError("The VPN gateway is currently offline.")
                state = load_state()
                if paired_slots(state).get(device) != slot:
                    raise ValueError("This device no longer has a picker slot.")
                if operation == "disconnect":
                    command("disable", "--now", unit)
                else:
                    command("stop", unit)
                    state["locations"][slot].update(type=kind, country=country, city="")
                    save_state(state)
                    command("enable", "--now", unit)
        except ValueError as error:
            message = str(error)
        except (OSError, subprocess.SubprocessError):
            message = "The gateway could not complete the request. Check Mysterium availability and VPS logs."
        finally:
            with self.guard:
                self.jobs[slot] = {"busy": False, "error": message}


class RequestHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(35)
        try:
            request = json.loads(self.rfile.readline(4097))
            operation, token, body = request
            if not isinstance(body, dict):
                raise ValueError("Invalid picker request.")
            data = self.server.control.handle(operation, token, body)
            status = 200
        except PermissionError as error:
            status, data = 403, {"error": str(error)}
        except (TypeError, ValueError) as error:
            status, data = 400, {"error": str(error)}
        except (OSError, subprocess.SubprocessError):
            status, data = 503, {"error": "The gateway or Mysterium is temporarily unavailable."}
        self.wfile.write(json.dumps([status, data]).encode() + b"\n")


class LocalServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True


def serve():
    SOCKET.unlink(missing_ok=True)
    with LocalServer(str(SOCKET), RequestHandler) as server:
        os.chown(SOCKET, 0, grp.getgrnam("mvg-download").gr_gid)
        SOCKET.chmod(0o660)
        server.control = Control()
        try:
            server.serve_forever()
        finally:
            SOCKET.unlink(missing_ok=True)
