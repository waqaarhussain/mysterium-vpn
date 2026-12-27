import fcntl
import ipaddress
import json
import os
import re
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

ROOT = Path("/var/lib/mysterium-gateway")
RUN = Path("/run/mysterium-gateway")
APP = Path("/opt/mysterium-gateway/current")
BYPASS = "45.88.89.23"
WG = "mvg-wg"
XFRM = "mvg-ipsec"
XFRM_ID = 279
TUNNEL_TABLE = 281
SLOTS = range(1, 11)
IP_TYPE = "residential"


def execute(*args, capture=False, check=True, data=None, timeout=None, env=None):
    return subprocess.run(args, input=data, text=True, check=check, env=env,
                          capture_output=capture, timeout=timeout)


def output(*args, data=None):
    return execute(*args, capture=True, data=data).stdout.strip()


def write_file(path, content, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(content.encode() if isinstance(content, str) else content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(temporary).unlink(missing_ok=True)


@contextmanager
def locked(path):
    path.parent.mkdir(mode=0o700, exist_ok=True, parents=True)
    with path.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def load_state():
    return json.loads((ROOT / "settings.json").read_text())


def save_state(state):
    write_file(ROOT / "settings.json", json.dumps(state, indent=2) + "\n")


def location_dir(slot):
    return ROOT / "locations" / str(slot)


def namespace(slot):
    return f"mvg-{slot}"


def veth(slot):
    return f"mvg-h{slot}"


def transit(slot, host=False):
    return f"172.30.253.{slot * 4 + (1 if host else 2)}"


def pool(slot, kind="wg", ipv6=False):
    if ipv6:
        return f"fd36:3708:{8 if kind == 'wg' else 9}:{slot}::/64"
    return f"10.{8 if kind == 'wg' else 9}.{slot}.0/24"


def client_ip(slot, client, kind="wg", ipv6=False):
    return str(ipaddress.ip_network(pool(slot, kind, ipv6))[client])


def validate_endpoint(name):
    name = name.strip().lower()
    try:
        return str(ipaddress.IPv4Address(name))
    except ValueError:
        if (len(name) <= 220 and "." in name
                and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                        for part in name.split(".")) and not name.rsplit(".", 1)[1].isdigit()):
            return name
        raise ValueError("Enter a public IPv4 address or a DNS hostname.")
