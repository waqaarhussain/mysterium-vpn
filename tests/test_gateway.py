import importlib.machinery
import importlib.util
import ipaddress
import json
import os
import plistlib
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

from mvg import common, download, main, network, profiles


def adapter_module():
    loader = importlib.machinery.SourceFileLoader("adapter", "bin/wg-quick")
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


class RoutingTests(unittest.TestCase):
    def test_allocations_and_dual_stack(self):
        addresses = {common.client_ip(slot, device, kind, family)
                     for slot in common.SLOTS for device in (2, 254)
                     for kind in ("wg", "ike") for family in (False, True)}
        self.assertEqual(len(addresses), 80)
        self.assertEqual(len({common.transit(slot, host) for slot in common.SLOTS for host in (False, True)}), 20)

    def test_intended_firewall_paths_for_every_slot(self):
        rules = network.host_firewall("eth0")
        for slot in common.SLOTS:
            for interface, kind in ((common.WG, "wg"), (common.XFRM, "ike")):
                subnet = common.pool(slot, kind)
                self.assertIn(f'iifname "{interface}" ip saddr {subnet} oifname "{common.veth(slot)}" accept', rules)
                self.assertIn(f'ip saddr {subnet} ip daddr {common.BYPASS} oifname "eth0" masquerade', rules)
            namespace_rules = network.namespace_firewall(slot)
            self.assertIn('policy drop;', namespace_rules)
            self.assertIn('oifname "mvpn-*" masquerade', namespace_rules)
            self.assertNotIn('oifname "mvg-link" masquerade', namespace_rules)

    def test_source_policy_and_fallback_on_all_slots(self):
        with patch.object(network, "execute") as run, patch.object(network, "output", side_effect=[
            "default via 192.0.2.1 dev eth0", "1"
        ]), patch.object(network, "resolver_config", return_value="nameserver 192.0.2.1\n"), patch.object(
            network, "setup_namespace"
        ), patch.object(network, "apply_nft"), patch.object(network, "link_exists", return_value=True):
            run.return_value.stdout = ""
            network.setup_host()
        commands = [call.args for call in run.call_args_list]
        for slot in common.SLOTS:
            table = str(28000 + slot)
            self.assertIn(("ip", "-4", "route", "replace", "unreachable", "default",
                           "metric", "32767", "table", table), commands)
            for interface, kind in ((common.WG, "wg"), (common.XFRM, "ike")):
                self.assertTrue(any(cmd[-6:] == ("iif", interface, "from", common.pool(slot, kind), "lookup", table)
                                    for cmd in commands))

    def test_adapter_removes_dns_and_config_hooks(self):
        adapter = adapter_module()
        wg = """[Interface]
PrivateKey = secret
Address = 10.0.0.2/24
DNS = 10.0.0.1
Table = auto
PostUp = arbitrary vendor hook
[Peer]
PublicKey = pub
Endpoint = 192.0.2.200:51820
AllowedIPs = 0.0.0.0/0
"""
        filtered = adapter.normalize(wg)
        self.assertIn("Table = 281", filtered)
        self.assertNotIn("DNS =", filtered)
        self.assertNotIn("PostUp", filtered)
        with self.assertRaisesRegex(ValueError, "covering nearly all IPv4"):
            adapter.normalize(wg.replace("0.0.0.0/0", "192.0.2.0/24"))

    def test_adapter_preserves_sparse_vendor_route_exclusions_and_rejects_split_tunnels(self):
        adapter = adapter_module()
        # The real service excluded six individual addresses. Use documentation
        # addresses for a matching nearly-full-tunnel regression fixture.
        omitted = ["0.0.0.0", "192.0.2.1", "192.0.2.50", "198.51.100.8",
                   "198.51.100.100", "203.0.113.20"]
        allowed = [ipaddress.ip_network("0.0.0.0/0")]
        for address in omitted:
            target = ipaddress.ip_network(address)
            allowed = [part for route in allowed for part in
                       (list(route.address_exclude(target)) if target.subnet_of(route) else [route])]
        routes = ", ".join(map(str, allowed)) + ", ::/1, 8000::/1"
        config = ("[Interface]\nPrivateKey = secret\nAddress = 10.0.0.2/24\n"
                  "[Peer]\nPublicKey = peer\nEndpoint = 192.0.2.200:51820\nAllowedIPs = " + routes)
        normalized, exclusions = adapter.normalize_with_exclusions(config)
        self.assertEqual({str(route.network_address) for route in exclusions}, set(omitted))
        self.assertTrue(all(route.prefixlen == 32 for route in exclusions))
        self.assertIn("AllowedIPs = " + routes, normalized)
        self.assertIn("Table = 281", normalized)
        self.assertEqual(sum(route.num_addresses for route in allowed), (1 << 32) - 6)
        with patch.object(adapter.subprocess, "run") as run:
            adapter.prepare_exclusion_routes(exclusions)
            commands = [call.args[0] for call in run.call_args_list]
            self.assertEqual(commands[0], ("ip", "-4", "route", "replace", "unreachable",
                                            "default", "metric", "32767", "table", "281"))
            self.assertEqual(commands[1], ("ip", "-4", "route", "flush", "table", "281", "proto", "201"))
            self.assertEqual(set(commands[2:]), {
                ("ip", "-4", "route", "replace", "unreachable", str(route), "proto",
                 "201", "metric", "32766", "table", "281") for route in exclusions})
            self.assertTrue(all(call.kwargs["check"] for call in run.call_args_list))
        with patch.object(adapter.subprocess, "run", side_effect=subprocess.CalledProcessError(1, "ip")):
            with self.assertRaises(subprocess.CalledProcessError):
                adapter.prepare_exclusion_routes(exclusions)
        for incomplete in ("0.0.0.0/1", "192.0.2.0/24", "::/0", "0.0.0.0/1, 0.0.0.0/1"):
            with self.assertRaisesRegex(ValueError, "nearly all IPv4"):
                adapter.normalize(config.replace(routes, incomplete))

    def test_capacity(self):
        self.assertEqual(main.next_id({"1": {}, "2": {}}, common.SLOTS), "3")
        with self.assertRaisesRegex(ValueError, "Capacity"):
            main.next_id({str(slot): {} for slot in common.SLOTS}, common.SLOTS)


class CertificateExportTests(unittest.TestCase):
    def test_existing_device_cert_reexported_under_swanctl_x509(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            swan = root / "swanctl"
            config = swan / "conf.d" / "mvg.conf"
            state = {"endpoint": "vpn.example.test", "locations": {"1": {"name": "UK"}},
                     "clients": {"2": "Phone"}}
            device = root / "profiles" / "1" / "2"
            device.mkdir(parents=True)
            for name, value in (("wireguard.conf", b"private-device-config"),
                                ("wireguard.pub", b"peer-public-key"),
                                ("device.pem", b"test-public-certificate"),
                                ("apple.mobileconfig", b"private-apple-profile")):
                (device / name).write_bytes(value)
            (root / "server.wg").write_text("private-server-key")
            with patch.multiple(profiles, ROOT=root, SWAN=swan, IKE_CONFIG=config), \
                patch.object(profiles, "init_keys"), patch.object(profiles, "output", return_value="server-pub"), \
                patch.object(profiles, "execute") as run:
                profiles.sync_profiles(state)
                exported = swan / "x509" / "mvg-1-2-device.pem"
                self.assertEqual(exported.read_bytes(), (device / "device.pem").read_bytes())
                self.assertIn("certs = mvg-1-2-device.pem", config.read_text())
                self.assertNotIn(str(device), config.read_text())
                exported.unlink()
                profiles.sync_profiles(state)
                self.assertEqual(exported.read_bytes(), (device / "device.pem").read_bytes())
                self.assertEqual((device / "wireguard.conf").read_bytes(), b"private-device-config")
                self.assertEqual((device / "apple.mobileconfig").read_bytes(), b"private-apple-profile")
                self.assertEqual(list((swan / "x509").iterdir()), [exported])
                self.assertEqual(run.call_args.args, ("swanctl", "--load-all", "--noprompt"))


@unittest.skipUnless(shutil.which("wg") and shutil.which("openssl"), "wg and openssl are required")
class ProfileTests(unittest.TestCase):
    def test_backfill_in_both_directions_and_reuse_keys(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            endpoint = "vpn.example.test"
            state = {"endpoint": endpoint,
                     "locations": {"1": {"name": "UK"}}, "clients": {"2": "Phone & TV"}}
            location = root / "profiles" / "1" / "2"
            k = root / "swanctl" / "conf.d" / "mvg.conf"
            with patch.multiple(profiles, ROOT=root, SWAN=root / "swanctl", IKE_CONFIG=k), patch.object(
                profiles, "execute", side_effect=lambda *args, **kw: common.execute(*args, **kw)
                if args[0] == "openssl" else None
            ):
                profiles.sync_profiles(state)
                original = {file.name: file.read_bytes() for file in location.iterdir()}
                state["locations"]["2"] = {"name": "France"}
                profiles.sync_profiles(state)
                self.assertTrue((root / "profiles" / "2" / "2" / "wireguard.conf").is_file())
                state["clients"]["3"] = "Second device"
                profiles.sync_profiles(state)
                self.assertTrue((root / "profiles" / "1" / "3" / "apple.mobileconfig").is_file())
                self.assertTrue((root / "profiles" / "2" / "3" / "apple.mobileconfig").is_file())
                self.assertEqual(original, {file.name: file.read_bytes() for file in location.iterdir()})
            server_conf = (root / "wireguard.conf").read_text()
            self.assertEqual(server_conf.count("[Peer]"), 4)
            self.assertEqual(k.read_text().count("auth = pubkey"), 8)
            self.assertNotIn("dns =", k.read_text())
            config = original["wireguard.conf"].decode()
            self.assertNotIn("DNS =", config)
            self.assertIn("::/0", config)
            apple = plistlib.loads(original["apple.mobileconfig"])
            _, pkcs12, vpn = apple["PayloadContent"]
            self.assertEqual(vpn["IKEv2"]["PayloadCertificateUUID"], pkcs12["PayloadUUID"])
            self.assertEqual(vpn["IKEv2"]["RemoteIdentifier"], endpoint)
            self.assertEqual(vpn["IKEv2"]["LocalIdentifier"], "mvg-1-2.mvg.invalid")
            self.assertEqual(vpn["IKEv2"]["ExcludeLocalNetworks"], 1)
            self.assertEqual(apple["PayloadDisplayName"], "Phone & TV | UK")
            profile_cert = root / "client.p12"
            profile_cert.write_bytes(pkcs12["PayloadContent"])
            subprocess.run(("openssl", "pkcs12", "-info", "-noout", "-in", str(profile_cert),
                            "-passin", "env:TEST_P12"),
                           env={**os.environ, "TEST_P12": pkcs12["Password"]},
                           check=True, capture_output=True)
            common.execute("openssl", "verify", "-CAfile", str(root / "pki" / "ca.pem"),
                           "-purpose", "sslclient", str(location / "device.pem"), capture=True)


class DownloadTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("openssl"), "openssl is required")
    def test_trusted_tls_path_expiry_and_no_listing(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            cert, key = directory / "cert.pem", directory / "key.pem"
            common.execute("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                           "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                           "-out", str(cert), "-keyout", str(key), capture=True)
            tls = download.context(cert, key)
            profile = directory / ("a" * 32 + ".mobileconfig")
            profile.write_bytes(b"sample")
            with download.Server(("127.0.0.1", 0), tls, directory) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    base = f"https://127.0.0.1:{server.server_port}/"
                    trusted = ssl.create_default_context(cafile=str(cert))
                    with urllib.request.urlopen(base + profile.name, context=trusted, timeout=3) as response:
                        self.assertEqual(response.read(), b"sample")
                        self.assertEqual(response.headers["Cache-Control"], "no-store")
                    head = urllib.request.Request(base + profile.name, method="HEAD")
                    with urllib.request.urlopen(head, context=trusted, timeout=3) as response:
                        self.assertEqual(response.headers["Content-Length"], "6")
                        self.assertEqual(response.read(), b"")
                    old = time.time() - download.LIFETIME - 10
                    os.utime(profile, (old, old))
                    for suffix in (profile.name, "", "../key.pem"):
                        with self.assertRaises(urllib.error.HTTPError) as error:
                            urllib.request.urlopen(base + suffix, context=trusted, timeout=3)
                        self.assertEqual(error.exception.code, 404)
                finally:
                    server.shutdown()
                    thread.join(timeout=3)


class OfficialCLITests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("MVG_TEST_CLI"), "set MVG_TEST_CLI to the verified CLI binary")
    def test_actual_cli_uses_independent_state_paths(self):
        binary = os.environ["MVG_TEST_CLI"]

        def cli(home, *args):
            return subprocess.run((binary, *args), env={**os.environ, "XDG_CONFIG_HOME": str(home),
                                                        "XDG_CACHE_HOME": str(home / "cache")},
                                  check=True, text=True, capture_output=True).stdout.strip()

        with tempfile.TemporaryDirectory() as temporary:
            one = Path(temporary) / "one"
            two = Path(temporary) / "two"
            self.assertNotEqual(cli(one, "config", "path"), cli(two, "config", "path"))
            cli(one, "config", "set", "country", "US")
            cli(two, "config", "set", "country", "GB")
            self.assertEqual(cli(one, "config", "get", "country"), "US")
            self.assertEqual(cli(two, "config", "get", "country"), "GB")
            self.assertEqual(json.loads(cli(one, "config"))["country"], "US")


if __name__ == "__main__":
    unittest.main()
