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
AUTH_VERSION = 3
MIN_PASSWORD = 8
MAX_PASSWORD = 128
DEVICE_PASSWORD_LENGTH = 8
DEVICE_PASSWORD_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
LOGIN_ATTEMPTS = 5
LOGIN_RETRY = 300


def settings():
    return json.loads((ROOT / "picker.json").read_text())


def save(config):
    write_file(ROOT / "picker.json", json.dumps(config))


def digest(secret):
    return hashlib.sha256(secret.encode()).hexdigest()


def password_hash(password, salt):
    return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=32768, r=8, p=1, maxmem=64 * 1024 * 1024).hex()


def command(*args, check=True):
    return execute("systemctl", *args, check=check, capture=True, timeout=95)


def configured(config):
    return config.get("auth_version") == AUTH_VERSION


def existing_admin_access(state):
    # Existing devices used the shared administrator password. Keep them
    # admin-managed without issuing any new credentials or changing profiles.
    return {owner: {"role": "admin"} for owner in paired_slots(state)
            if owner in state["clients"]}


def auth_settings(state=None):
    """Read/migrate under picker.lock. Version 2 used one admin password."""
    config = settings()
    if config.get("auth_version") == 2:
        current = state if state is not None else load_state()
        config["auth_version"] = AUTH_VERSION
        config["device_access"] = existing_admin_access(current)
        # Old sessions had no explicit scope. Require one fresh password login.
        config["sessions"] = {}
        save(config)
    return config


def require_configured(config):
    if not configured(config):
        raise ValueError("Set the shared admin password first with sudo mvg picker-password.")


def prompt_password():
    password = getpass(f"Shared admin picker password ({MIN_PASSWORD}-{MAX_PASSWORD} characters): ")
    if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
        raise ValueError(f"Use a strong password of {MIN_PASSWORD} to {MAX_PASSWORD} characters.")
    if password != getpass("Confirm shared admin picker password: "):
        raise ValueError("Passwords do not match.")
    return password


def credential(password):
    salt = secrets.token_hex(16)
    return {"salt": salt, "password": password_hash(password, salt)}


def password_config(address, password, device_access=None):
    return dict(address=address, auth_version=AUTH_VERSION, **credential(password),
                device_access=device_access or {}, sessions={})


def password_matches(password, stored):
    return hmac.compare_digest(password_hash(password, stored["salt"]), stored["password"])


def device_password_owner(config, password):
    # Device passwords are generated from this alphabet, so other inputs only
    # need the admin check. The gateway has at most ten device slots.
    if len(password) != DEVICE_PASSWORD_LENGTH or any(c not in DEVICE_PASSWORD_ALPHABET for c in password):
        return None
    for owner, access in config.get("device_access", {}).items():
        if access.get("role") == "device" and password_matches(password, access):
            return owner
    return None


def password_owner(config, password):
    if password_matches(password, config):
        return "admin"
    return device_password_owner(config, password)


def print_url(state):
    print(f"Shared picker: https://{state['endpoint']}/picker/")


def set_password():
    try:
        settings()
    except FileNotFoundError as error:
        raise ValueError("Set up the picker first with sudo mvg picker-setup.") from error
    password = prompt_password()
    state = load_state()
    with locked(ROOT / "picker.lock"):
        config = auth_settings(state)
        if configured(config):
            if device_password_owner(config, password) is not None:
                raise ValueError("The admin password must be different from every device password.")
            access = config["device_access"]
        else:
            access = existing_admin_access(state)
        # Preserve individual device credentials; never carry legacy PINs or
        # invites forward. Rotating the master password signs out all browsers.
        save(password_config(config["address"], password, access))
    print("Shared admin password set. All browser sessions revoked; device passwords are unchanged.")
    print_url(state)


def revoke():
    with locked(ROOT / "picker.lock"):
        config = auth_settings()
        config["sessions"] = {}
        config.pop("invites", None)
        config.pop("trusted_devices", None)
        save(config)


def device_role(state, owner):
    with locked(ROOT / "picker.lock"):
        try:
            config = auth_settings(state)
        except FileNotFoundError as error:
            raise ValueError("Enable the location picker first with sudo mvg picker-setup.") from error
        require_configured(config)
        if owner in paired_slots(state) and owner in state["clients"]:
            return config["device_access"].get(owner, {}).get("role")
        return None


def configure_device_access(state, owner, admin, reset=False):
    """Set a role or reset its password locally; return a new secret once."""
    if owner == "admin" or owner not in paired_slots(state) or owner not in state["clients"]:
        raise ValueError("Select a registered picker device.")
    with locked(ROOT / "picker.lock"):
        config = auth_settings(state)
        require_configured(config)
        access = config["device_access"]
        previous = access.get(owner, {}).get("role")
        if admin:
            if previous == "admin":
                return None
            access[owner] = {"role": "admin"}
            password = None
        else:
            if previous == "device" and not reset:
                return None
            # Check collisions against the admin password and every device,
            # including the password being replaced, before granting access.
            for _ in range(32):
                password = "".join(secrets.choice(DEVICE_PASSWORD_ALPHABET)
                                   for _ in range(DEVICE_PASSWORD_LENGTH))
                if password_owner(config, password) is None:
                    break
            else:
                raise ValueError("Unable to generate a unique device password; try again.")
            access[owner] = {"role": "device", **credential(password)}
        config["sessions"] = {key: value for key, value in config["sessions"].items()
                              if value.get("owner") != owner}
        save(config)
        return password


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
        password = prompt_password()
        with locked(ROOT / "picker.lock"):
            save(password_config(address, password, existing_admin_access(state)))
    else:
        with locked(ROOT / "picker.lock"):
            config = auth_settings(state)
        if not configured(config):
            set_password()
    print("Approve the Mysterium catalogue connection in your browser. It only requests location lists.", flush=True)
    with locked(ROOT / "catalog.lock"):
        network.cli(1, "auth", timeout=330, state_slot="catalog")
    command("enable", "--now", "mvg-picker.service", "mvg-picker-catalog.timer")
    command("restart", "mvg-download.service")
    print_url(state)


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
        with locked(ROOT / "picker.lock"):
            config = auth_settings()
            # Old pairing/PIN formats are never accepted. Existing shared
            # admin passwords are preserved by the version 2 migration.
            if not configured(config):
                raise PermissionError("Set the shared admin password on the VPS with sudo mvg picker-password.")
            now = time.time()
            key = digest(token) if isinstance(token, str) and TOKEN.fullmatch(token) else None
            sessions = config["sessions"]
            if operation == "login":
                password = body.get("password")
                if now < config.get("login_retry", 0):
                    raise PermissionError("Too many login attempts. Try again in five minutes.")
                if not isinstance(password, str) or not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
                    raise PermissionError("Invalid picker password.")
                try:
                    owner = password_owner(config, password)
                except UnicodeError:
                    raise PermissionError("Invalid picker password.") from None
                if owner is None:
                    attempts = config.get("login_attempts", 0) + 1
                    config["login_attempts"] = attempts % LOGIN_ATTEMPTS
                    if attempts >= LOGIN_ATTEMPTS:
                        config["login_retry"] = now + LOGIN_RETRY
                    save(config)
                    raise PermissionError("Invalid picker password.")
                config.pop("login_attempts", None)
                config.pop("login_retry", None)
                config["sessions"] = {k: item for k, item in sessions.items()
                                      if item["expires"] > now and k != key}
                token = secrets.token_urlsafe(24)
                config["sessions"][digest(token)] = {"owner": owner, "expires": now + SESSION_AGE}
                save(config)
                return token
            if operation == "logout":
                if key in sessions:
                    del sessions[key]
                    save(config)
                return ""
            session = sessions.get(key)
            if not session or session["expires"] <= now:
                raise PermissionError("Sign in with your picker password.")
            owner = session.get("owner")
            if owner != "admin" and config["device_access"].get(owner, {}).get("role") != "device":
                raise PermissionError("Sign in with your picker password.")
            return owner

    def handle(self, operation, token, body):
        if operation not in {"login", "logout", "devices", "locations", "connect", "disconnect"}:
            raise ValueError("Unknown picker action.")
        identity = self.authenticate(token, operation, body)
        if operation in ("login", "logout"):
            return {"token": identity}
        state = load_state()
        slots = {owner: slot for owner, slot in paired_slots(state).items()
                 if owner in state["clients"]}
        admin = identity == "admin"
        if admin:
            authorized = slots
        elif identity in slots:
            authorized = {identity: slots[identity]}
        else:
            raise PermissionError("This device is no longer registered. Contact your administrator.")
        if operation == "devices":
            devices = [self.device(state, device, slot) for device, slot in authorized.items()]
            if admin:
                devices.extend({"id": device, "name": name, "needs_setup": True}
                               for device, name in state["clients"].items() if device not in authorized)
            return {"admin": admin, "devices": devices}
        if operation == "locations":
            return catalog(body.get("type", IP_TYPE), body.get("country", ""))
        if operation in ("connect", "disconnect"):
            device = body.get("device")
            if not isinstance(device, str) or device not in authorized:
                if not admin:
                    raise PermissionError("This password can only control its assigned device.")
                raise ValueError("Choose a registered picker device.")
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
