import ipaddress
import os
import plistlib
import secrets
import shutil
import ssl
import tempfile
import uuid
from pathlib import Path

from .common import ROOT, WG, XFRM_ID, client_ip, execute, output, write_file

SWAN = Path("/etc/swanctl")
IKE_CONFIG = SWAN / "conf.d" / "mysterium-gateway.conf"


def openssl(*args, env=None):
    execute("openssl", *map(str, args), capture=True, env=env)


def identity_paths():
    return ROOT / "pki", SWAN / "x509ca" / "mvg-ca.pem", SWAN / "x509" / "mvg-server.pem"


def init_keys(endpoint):
    private = ROOT / "server.wg"
    if not private.exists():
        write_file(private, output("wg", "genkey") + "\n")
    pki, ca_cert, server_cert = identity_paths()
    pki.mkdir(parents=True, exist_ok=True, mode=0o700)
    pairs = [(pki / "ca.key", pki / "ca.pem"), (pki / "server.key", pki / "server.pem")]
    for key, cert in pairs:
        if key.exists() != cert.exists():
            raise ValueError(f"Incomplete IKEv2 identity at {cert}. Restore the key and certificate as a pair.")
    if not pairs[0][0].exists():
        with tempfile.TemporaryDirectory(dir=pki) as directory:
            staging = Path(directory)
            openssl("req", "-x509", "-newkey", "rsa:3072", "-nodes", "-sha256", "-days", 3650,
                    "-subj", "/CN=Mysterium Gateway IKEv2 CA", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                    "-keyout", staging / "ca.key", "-out", staging / "ca.pem")
            for asset in ("ca.key", "ca.pem"):
                write_file(pki / asset, (staging / asset).read_bytes())
    if not pairs[1][0].exists():
        try:
            ipaddress.IPv4Address(endpoint)
            san = "IP:" + endpoint
        except ValueError:
            san = "DNS:" + endpoint
        with tempfile.TemporaryDirectory(dir=pki) as directory:
            staging = Path(directory)
            sign(staging, "server", endpoint, san, "serverAuth", pki)
            for asset in ("server.key", "server.pem"):
                write_file(pki / asset, (staging / asset).read_bytes())
    write_file(ca_cert, (pki / "ca.pem").read_bytes())
    write_file(server_cert, (pki / "server.pem").read_bytes())
    write_file(SWAN / "private" / "mvg-server.key", (pki / "server.key").read_bytes())


def sign(directory, label, cn, san, purpose, pki):
    key = directory / f"{label}.key"
    csr = directory / f"{label}.csr"
    ext = directory / f"{label}.ext"
    cert = directory / f"{label}.pem"
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={cn[:64]}",
            "-keyout", key, "-out", csr)
    ext.write_text(f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                   f"extendedKeyUsage={purpose}\nsubjectAltName={san}\n")
    openssl("x509", "-req", "-in", csr, "-CA", pki / "ca.pem", "-CAkey", pki / "ca.key",
            "-set_serial", "0x" + secrets.token_hex(19), "-sha256", "-days", 825,
            "-extfile", ext, "-out", cert)


def pair_id(slot, number):
    return f"mvg-{slot}-{number}"


def pair_dir(slot, number):
    return ROOT / "profiles" / str(slot) / str(number)


def apple_profile(endpoint, identity, display, ca, pkcs12, password):
    prefix = f"com.waqaar.mysterium-gateway.{identity}"

    def payload(suffix, name, kind, **fields):
        return dict(PayloadDisplayName=name, PayloadIdentifier=f"{prefix}.{suffix}",
                    PayloadType=kind, PayloadUUID=str(uuid.uuid4()), PayloadVersion=1, **fields)

    authority = payload("ca", "Mysterium Gateway IKEv2 CA", "com.apple.security.root",
                        PayloadContent=ca)
    certificate = payload("certificate", display, "com.apple.security.pkcs12",
                          PayloadContent=pkcs12, Password=password)
    vpn = payload("vpn", display, "com.apple.vpn.managed", UserDefinedName=display,
                  VPNType="IKEv2", IKEv2={
                      "AuthenticationMethod": "Certificate",
                      "PayloadCertificateUUID": certificate["PayloadUUID"],
                      "RemoteAddress": endpoint,
                      "RemoteIdentifier": endpoint,
                      "LocalIdentifier": identity,
                      "ExtendedAuthEnabled": 0,
                      "IncludeAllNetworks": 1,
                      "ExcludeLocalNetworks": 1,
                      "ExcludeAPNs": 0,
                      "ExcludeCellularServices": 0,
                      "EnablePFS": 1,
                      "IKESecurityAssociationParameters": {
                          "EncryptionAlgorithm": "AES-256", "IntegrityAlgorithm": "SHA2-256",
                          "DiffieHellmanGroup": 14, "LifeTimeInMinutes": 1440,
                      },
                      "ChildSecurityAssociationParameters": {
                          "EncryptionAlgorithm": "AES-256", "IntegrityAlgorithm": "SHA2-256",
                          "DiffieHellmanGroup": 14, "LifeTimeInMinutes": 60,
                      },
                  })
    return plistlib.dumps(payload("profile", display, "Configuration", PayloadScope="System",
                                  PayloadContent=[authority, certificate, vpn]))


def wireguard_config(endpoint, slot, number, private_key, public_key, picker_ipv4=None):
    routes = ["0.0.0.0/0"]
    if picker_ipv4:
        default = ipaddress.IPv4Network("0.0.0.0/0")
        routes = [str(route) for route in default.address_exclude(ipaddress.IPv4Network(picker_ipv4))]
    allowed_ips = ", ".join([*routes, "::/0"])
    return f"""[Interface]
PrivateKey = {private_key}
Address = {client_ip(slot, number)}/32, {client_ip(slot, number, ipv6=True)}/128
MTU = 1280
[Peer]
PublicKey = {public_key}
AllowedIPs = {allowed_ips}
Endpoint = {endpoint}:51820
PersistentKeepalive = 25
"""


def generate_pair(state, slot, number, display, server_public):
    final = pair_dir(slot, number)
    if final.exists():
        for name in ("wireguard.conf", "wireguard.pub", "device.pem", "apple.mobileconfig"):
            if not (final / name).is_file():
                raise ValueError(f"Incomplete saved profile in {final}. Restore its files before syncing.")
        return
    final.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    identity = pair_id(slot, number) + ".mvg.invalid"
    pki, _, _ = identity_paths()
    with tempfile.TemporaryDirectory(dir=final.parent) as directory:
        staging = Path(directory)
        files = staging / "profile"
        files.mkdir(mode=0o700)
        private = output("wg", "genkey")
        public = output("wg", "pubkey", data=private + "\n")
        endpoint = state["endpoint"]
        write_file(files / "wireguard.conf", wireguard_config(endpoint, slot, number, private, server_public,
                       state["locations"][str(slot)].get("picker_ipv4")))
        write_file(files / "wireguard.pub", public + "\n")
        sign(staging, "client", identity, "DNS:" + identity, "clientAuth", pki)
        password = secrets.token_urlsafe(18)
        openssl("pkcs12", "-export", "-inkey", staging / "client.key", "-in", staging / "client.pem",
                "-out", staging / "client.p12", "-passout", "env:MVG_P12_PASSWORD",
                env={**os.environ, "MVG_P12_PASSWORD": password})
        pem = (pki / "ca.pem").read_text()
        ca = ssl.PEM_cert_to_DER_cert(pem)
        write_file(files / "apple.mobileconfig",
                   apple_profile(endpoint, identity, display, ca, (staging / "client.p12").read_bytes(), password))
        shutil.copyfile(staging / "client.pem", files / "device.pem")
        files.rename(final)
        fd = os.open(final.parent, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def ike_pair(state, slot, number):
    item = pair_id(slot, number)
    return f"""    {item} {{
        version = 2
        encap = yes
        proposals = aes256-sha256-modp2048
        reauth_time = 0s
        send_cert = always
        fragmentation = yes
        pools = {item}-v4, {item}-v6
        local {{
            auth = pubkey
            certs = mvg-server.pem
            id = {state["endpoint"]}
        }}
        remote {{
            auth = pubkey
            certs = {item}-device.pem
            id = {item}.mvg.invalid
        }}
        children {{
            internet {{
                local_ts = 0.0.0.0/0, ::/0
                remote_ts = dynamic
                if_id_in = {XFRM_ID}
                if_id_out = {XFRM_ID}
                esp_proposals = aes256-sha256-modp2048
                dpd_action = clear
            }}
        }}
        dpd_delay = 30s
    }}
"""


def sync_profiles(state):
    init_keys(state["endpoint"])
    private_path = ROOT / "server.wg"
    server_public = output("wg", "pubkey", data=private_path.read_text())
    peers = [f"[Interface]\nPrivateKey = {private_path.read_text().strip()}\nListenPort = 51820\n"]
    connections = []
    pools = []
    for slot, location in state["locations"].items():
        slot = int(slot)
        for number, name in state["clients"].items():
            if location.get("owner", number) != number:
                continue
            number = int(number)
            generate_pair(state, slot, number, f'{name} | {location["name"]}', server_public)
            directory = pair_dir(slot, number)
            item = pair_id(slot, number)
            # swanctl's confinement permits its own credential directory, not
            # the private gateway state directory. Export only the public
            # certificate, preserving the per-device authentication binding.
            write_file(SWAN / "x509" / f"{item}-device.pem",
                       (directory / "device.pem").read_bytes(), mode=0o644)
            public = (directory / "wireguard.pub").read_text().strip()
            ipv4 = client_ip(slot, number)
            ipv6 = client_ip(slot, number, ipv6=True)
            peers.append(f"[Peer]\nPublicKey = {public}\nAllowedIPs = {ipv4}/32, {ipv6}/128\n")
            connections.append(ike_pair(state, slot, number))
            pools.extend([f"    {item}-v4 {{\n        addrs = {client_ip(slot, number, 'ike')}/32\n    }}\n",
                          f"    {item}-v6 {{\n        addrs = {client_ip(slot, number, 'ike', True)}/128\n    }}\n"])
    write_file(ROOT / "wireguard.conf", "\n".join(peers))
    write_file(IKE_CONFIG, "connections {\n" + "".join(connections) + "}\npools {\n" + "".join(pools) + "}\n")
    execute("wg", "syncconf", WG, str(ROOT / "wireguard.conf"))
    execute("swanctl", "--load-all", "--noprompt")
