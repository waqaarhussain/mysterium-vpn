import contextlib
import io
import ipaddress
import json
import ssl
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mvg import common, download, main, picker, profiles


class PickerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name)
        self.roots = patch.multiple(picker, ROOT=self.path, RUN=self.path)
        self.roots.start()
        self.addCleanup(self.roots.stop)
        self.state = {"endpoint": "vpn.example.test", "clients": {"2": "iPhone", "3": "iPad"},
                      "locations": {"1": {"owner": "2", "type": "residential", "country": "US", "city": "New York"},
                                    "2": {"owner": "3", "type": "residential", "country": "CA", "city": ""}}}
        self.control = picker.Control()
        self.addCleanup(self.control.pool.shutdown)
        self.tokens = {}
        config = dict(address="192.0.2.1", salt="ab" * 16, invites={}, sessions={})
        config["pin"] = picker.password_hash("test-pin", config["salt"])
        for index, owner in enumerate(("2", "3", "admin")):
            code = str(index) * 32
            config["invites"][picker.digest(code)] = {"owner": owner, "expires": 9e9}
            self.tokens[owner] = code
        picker.save(config)

    def pair(self, owner):
        return self.control.handle("pair", None, {"code": self.tokens[owner]})["token"]

    def test_one_time_pairing_and_device_access(self):
        one = self.pair("2")
        two = self.pair("3")
        with self.assertRaises(PermissionError):
            self.pair("2")
        with patch.object(picker, "load_state", return_value=self.state), patch.object(
            picker, "command", return_value=SimpleNamespace(returncode=1)
        ):
            devices = self.control.handle("devices", one, {})["devices"]
            self.assertEqual([item["name"] for item in devices], ["iPhone"])
            self.assertEqual([item["name"] for item in self.control.handle("devices", two, {})["devices"]], ["iPad"])
            with self.assertRaises(PermissionError):
                self.control.handle("disconnect", one, {"device": "3"})
            with self.assertRaises(PermissionError):
                self.control.handle("admin", one, {"pin": "test-pin"})

    def test_unique_device_links_are_bound_to_the_named_slot(self):
        links = []
        for device in ("2", "3"):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                picker.print_invite(device, self.state)
            self.assertIn("https://vpn.example.test/picker/#pair=", output.getvalue())
            links.append(output.getvalue().split("#pair=", 1)[1].strip())
        self.assertNotEqual(*links)
        sessions = [self.control.handle("pair", None, {"code": code})["token"] for code in links]
        for session, owner in zip(sessions, ("2", "3")):
            self.assertEqual(self.control.authenticate(session, "devices", {})[0], owner)

    def invite(self, owner):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            picker.print_invite(owner, self.state)
        line = output.getvalue().splitlines()[-1]
        return line.split("#pair=", 1)[1] if owner != "admin" else line.split(": ", 1)[1]

    def redeem(self, code, **body):
        return self.control.handle("pair", None, {"code": code, **body})["token"]

    def test_multiple_links_and_browser_sessions_for_same_device(self):
        # Issuing a second link must not invalidate the first link or browser.
        first, second = self.invite("2"), self.invite("2")
        one, two = self.redeem(first), self.redeem(second)
        third = self.redeem(self.invite("2"))
        with self.assertRaises(PermissionError):
            self.redeem(first)
        for token in (one, two, third):
            self.assertEqual(self.control.authenticate(token, "devices", {})[:2], ("2", False))
        picker.revoke("2")
        for token in (one, two, third):
            with self.assertRaises(PermissionError):
                self.control.authenticate(token, "devices", {})

    def test_multiple_pin_admin_browsers_unlock_independently(self):
        one, two = self.redeem(self.invite("admin"), admin_only=True), self.redeem(self.invite("admin"), admin_only=True)
        with patch.object(picker, "load_state", return_value=self.state), patch.object(
            picker, "command", return_value=SimpleNamespace(returncode=1)
        ):
            locked = self.control.handle("devices", two, {})
            self.assertTrue(locked["admin_paired"])
            self.assertFalse(locked["admin"])
            self.control.handle("admin", one, {"pin": "test-pin"})
            self.assertTrue(self.control.handle("devices", one, {})["admin"])
            self.assertFalse(self.control.handle("devices", two, {})["admin"])
            self.control.handle("admin", two, {"pin": "test-pin"})
            for token in (one, two):
                self.assertEqual(len(self.control.handle("devices", token, {})["devices"]), 2)

    def test_trusted_admin_device_requires_new_server_issued_link_and_downgrades(self):
        old = self.pair("2")
        normal = self.pair("3")
        picker.set_device_admin("2", True)
        first, other = self.redeem(self.invite("2")), self.redeem(self.invite("2"))
        unused = self.invite("2")
        with patch.object(picker, "load_state", return_value=self.state), patch.object(
            picker, "command", return_value=SimpleNamespace(returncode=1)
        ):
            def current(token):
                return self.control.handle("devices", token, {})
            for token in (first, other):
                data = current(token)
                self.assertTrue(data["admin"])
                self.assertEqual([item["name"] for item in data["devices"]], ["iPhone", "iPad"])
                self.assertTrue(self.control.handle("admin", token, {})["admin"])
            self.assertEqual(len(current(old)["devices"]), 1)
            self.assertFalse(current(old)["admin"])
            self.assertEqual([item["name"] for item in current(normal)["devices"]], ["iPad"])
            with self.assertRaises(PermissionError):
                self.control.handle("disconnect", normal, {"device": "2"})
            picker.set_device_admin("2", False)
            self.assertFalse(current(first)["admin"])
            self.assertEqual([d["name"] for d in current(other)["devices"]], ["iPhone"])
            picker.set_device_admin("2", True)
            self.assertFalse(current(first)["admin"])
            self.assertFalse(current(self.redeem(unused))["admin"])
            self.assertTrue(current(self.redeem(self.invite("2")))["admin"])

    def test_admin_pairing_form_rejects_non_admin_code_without_consuming_it(self):
        code = self.invite("2")
        with self.assertRaises(PermissionError):
            self.redeem(code, admin_only=True)
        # A browser cannot create an admin by supplying an extra JSON property.
        token = self.redeem(code, admin_grant="forged", admin=True)
        self.assertEqual(self.control.authenticate(token, "devices", {})[:2], ("2", False))

    def test_new_device_only_prompts_for_name_and_reuses_an_existing_profile(self):
        target = {"type": "residential", "country": "GB", "city": ""}
        profile = self.path / "4" / "wireguard.conf"
        profile.parent.mkdir()
        profile.write_text("[Interface]\nPrivateKey = test\n")
        with patch("builtins.input", side_effect=["Living room", "y", "Living room", ""]) as prompt, patch.object(
            main, "initial_device_target", return_value=target
        ) as authorize, patch.object(main.profiles, "pair_dir", return_value=profile.parent), patch.object(
            main.profiles, "sync_profiles"
        ), patch.object(main, "save_state") as save, patch.object(main, "execute") as qr, patch.object(
            picker, "print_invite"
        ) as invite:
            main.new_device(self.state)
            main.new_device(self.state)
            self.assertEqual(prompt.call_count, 4)
            self.assertTrue(picker.device_admin_enabled("4"))
            self.assertEqual(self.state["clients"]["4"], "Living room")
            self.assertEqual(self.state["locations"]["3"]["owner"], "4")
            authorize.assert_called_once_with(3)
            save.assert_called_once()
            self.assertEqual(qr.call_args.args[:3], ("qrencode", "-t", "UTF8"))
            self.assertEqual(qr.call_args.kwargs["data"], "[Interface]\nPrivateKey=test\n")
            self.assertEqual([call.args[0] for call in invite.call_args_list], ["4", "4"])

    def test_appletv_registration_prints_direct_profile_link_no_qr_and_reuses_slot(self):
        target = {"type": "residential", "country": "GB", "city": ""}
        directory = self.path / "4"
        directory.mkdir()
        (directory / "apple.mobileconfig").write_bytes(b"test-profile")
        url = "https://vpn.example.test/" + "a" * 32 + ".mobileconfig"
        output = io.StringIO()
        with contextlib.redirect_stdout(output), patch("builtins.input", side_effect=["Living Room Apple TV"] * 2) as prompt, patch.object(
            main, "initial_device_target", return_value=target
        ) as authorize, patch.object(main.profiles, "pair_dir", return_value=directory), patch.object(
            main.profiles, "sync_profiles"
        ), patch.object(main, "save_state") as save, patch.object(main, "print_wireguard_qr") as qr, patch.object(
            main.download, "publish", return_value=url
        ) as publish:
            main.new_apple_tv(self.state)
            main.new_apple_tv(self.state)
            self.assertEqual(prompt.call_count, 2)
            self.assertEqual(self.state["clients"]["4"], "Living Room Apple TV")
            self.assertEqual(self.state["locations"]["3"]["owner"], "4")
            authorize.assert_called_once_with(3)
            save.assert_called_once()
            qr.assert_not_called()
            self.assertEqual(publish.call_count, 2)
            for call in publish.call_args_list:
                self.assertEqual(call.args, (directory / "apple.mobileconfig", self.state["endpoint"]))
            self.assertFalse(picker.device_admin_enabled("4"))
        self.assertIn("Apple TV HTTPS profile install link (valid for 10 minutes): " + url, output.getvalue())
        self.assertEqual(output.getvalue().count("Private device link"), 2)
        self.assertNotIn("WireGuard profile", output.getvalue())

    def test_appletv_cannot_accidentally_repurpose_trusted_admin_identity(self):
        picker.set_device_admin("2", True)
        with patch("builtins.input", return_value="iPhone"), patch.object(
            main, "provision_device"
        ) as provision:
            with self.assertRaisesRegex(ValueError, "admin device"):
                main.new_apple_tv(self.state)
            provision.assert_not_called()
        self.assertTrue(picker.device_admin_enabled("2"))

    def test_admin_pairing_and_pin(self):
        token = self.pair("admin")
        with patch.object(picker, "load_state", return_value=self.state), patch.object(
            picker, "command", return_value=SimpleNamespace(returncode=1)
        ):
            self.assertEqual(self.control.handle("devices", token, {})["devices"], [])
            with self.assertRaises(PermissionError):
                self.control.handle("admin", token, {"pin": "wrong"})
            self.assertTrue(self.control.handle("admin", token, {"pin": "test-pin"})["admin"])
            self.assertEqual([item["name"] for item in self.control.handle("devices", token, {})["devices"]],
                             ["iPhone", "iPad"])

    def test_switch_and_disconnect_only_touch_assigned_slot(self):
        def catalog(kind, country="", fresh=False):
            self.assertTrue(fresh)
            self.assertEqual(country, "")
            return {"values": ["FR"]}

        with patch.object(picker, "catalog", side_effect=catalog), patch.object(
            picker, "load_state", return_value=self.state
        ), patch.object(picker, "save_state"), patch.object(
            picker, "command", return_value=SimpleNamespace(returncode=0)
        ) as command:
            original = dict(self.state["locations"]["2"])
            self.control.change("2", "1", "connect", {"country": "FR", "city": "Paris", "type": "residential"})
            self.control.change("2", "1", "disconnect", {})
            self.assertFalse(self.control.jobs["1"]["error"])
            self.assertEqual(self.state["locations"]["1"]["country"], "FR")
            self.assertEqual(self.state["locations"]["1"]["city"], "")
            self.assertEqual(self.state["locations"]["2"], original)
            self.assertEqual([call.args for call in command.call_args_list if "mvg-location@1.service" in call.args],
                             [("stop", "mvg-location@1.service"), ("enable", "--now", "mvg-location@1.service"),
                              ("disable", "--now", "mvg-location@1.service")])

    def test_country_catalog_sorted_by_name_and_never_queries_cities(self):
        table = ("Available countries (6) for IP type: residential\n\n"
                 "CODE  COUNTRY              CODE  COUNTRY\n"
                 "AU    Australia            GB    United Kingdom\n"
                 "AT    Austria              DE    Germany\n"
                 "CA    Canada               US    United States\n")
        with patch.object(picker.network, "cli", return_value=SimpleNamespace(stdout=table)) as cli:
            self.assertEqual(picker.catalog("residential")["values"],
                             ["AU", "AT", "CA", "DE", "GB", "US"])
            # Legacy open tabs asking for cities are given no options.
            self.assertEqual(picker.catalog("residential", "US")["values"], [])
            cli.assert_called_once_with(1, "countries", "--ip-type", "residential", capture=True,
                                        timeout=12, state_slot="catalog")

    def test_rejects_non_residential_even_for_authorized_device(self):
        token = self.pair("2")
        with patch.object(picker, "load_state", return_value=self.state), patch.object(
            picker, "command"
        ) as command:
            for operation, body in (("locations", {"type": "hosting"}),
                                    ("connect", {"device": "2", "type": "hosting"})):
                with self.assertRaises(ValueError):
                    self.control.handle(operation, token, body)
            self.control.change("2", "1", "connect",
                                {"country": "FR", "city": "", "type": "hosting"})
            self.assertIn("residential", self.control.jobs["1"]["error"])
            command.assert_not_called()

    def test_shared_https_link_cookie_and_cross_origin_rejection(self):
        cert, key = self.path / "cert.pem", self.path / "key.pem"
        common.execute("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                       "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                       "-out", str(cert), "-keyout", str(key), capture=True)
        trusted = ssl.create_default_context(cafile=str(cert))
        def transport(message):
            try:
                return 200, self.control.handle(*json.loads(message))
            except PermissionError as error:
                return 403, {"error": str(error)}

        with download.Server(
            ("127.0.0.1", 0), download.context(cert, key), self.path
        ) as web, patch.object(download, "picker_request", side_effect=transport), patch.object(
            picker, "load_state", return_value=self.state
        ), patch.object(picker, "command", return_value=SimpleNamespace(returncode=1)):
            threading.Thread(target=web.serve_forever, daemon=True).start()
            origin = f"https://127.0.0.1:{web.server_port}"
            try:
                with urllib.request.urlopen(origin + "/picker/", context=trusted) as page:
                    html = page.read()
                    self.assertIn(b"<title>VPN Location</title>", html)
                    self.assertIn(b'<h1 class="brand">VPN Location</h1>', html)
                    self.assertNotIn(b"Mysterium Gateway", html)
                    self.assertNotIn(b"Residential IP only", html)
                    self.assertNotIn(b"VPN location", html)
                    self.assertIn(b"/picker/app-compact-v5.js", html)
                    self.assertIn(b"/picker/style-compact-v1.css", html)
                    self.assertNotIn(b"Manage devices", html)
                    self.assertIn(b'<h2 class="device-name">', html)
                    self.assertIn(b'class="device-meta"', html)
                    self.assertIn(b'<form class="device-controls">', html)
                    self.assertIn(b'aria-label="Country"', html)
                    self.assertNotIn(b'name="city"', html)
                    self.assertIn(b'id="admin-pair-form"', html)
                    self.assertIn(b"sudo mvg picker-admin", html)
                    self.assertIn("frame-ancestors 'none'", page.headers["Content-Security-Policy"])

                with urllib.request.urlopen(origin + "/picker/app-compact-v5.js", context=trusted) as asset:
                    self.assertIn(b"countryCollator.compare", asset.read())
                    self.assertEqual(asset.headers["Cache-Control"], "no-store")

                with urllib.request.urlopen(origin + "/picker/style-compact-v1.css", context=trusted) as asset:
                    css = asset.read()
                    self.assertIn(b"flex: 0 0 109px; width: 109px", css)
                    self.assertIn(b"repeat(2, minmax(88px, 1fr))", css)
                    self.assertIn(b"min-height: 44px", css)
                    self.assertEqual(asset.headers["Cache-Control"], "no-store")

                def post(operation, body, sender=origin, cookie=""):
                    request = urllib.request.Request(origin + "/picker/api/" + operation,
                        data=json.dumps(body).encode(), headers={"Origin": sender, "Cookie": cookie,
                                                                "Content-Type": "application/json"})
                    return urllib.request.urlopen(request, context=trusted)

                with self.assertRaises(urllib.error.HTTPError) as rejected:
                    post("pair", {"code": self.tokens["2"]}, sender="https://outside.example")
                self.assertEqual(rejected.exception.code, 403)
                with post("pair", {"code": self.tokens["2"]}) as response:
                    self.assertEqual(json.load(response), {})
                    session = response.headers["Set-Cookie"]
                    self.assertIn("HttpOnly; SameSite=Strict", session)
                with post("devices", {}, cookie=session.split(";")[0]) as response:
                    self.assertEqual([device["name"] for device in json.load(response)["devices"]], ["iPhone"])
            finally:
                web.shutdown()

    def test_loopback_proxy_preserves_https_origin_and_secure_cookie(self):
        def transport(message):
            return 200, self.control.handle(*json.loads(message))

        with download.Server(("127.0.0.1", 0), directory=self.path) as backend, patch.object(
            download, "picker_request", side_effect=transport
        ):
            threading.Thread(target=backend.serve_forever, daemon=True).start()
            try:
                url = f"http://127.0.0.1:{backend.server_port}/picker/api/pair"
                payload = json.dumps({"code": self.tokens["2"]}).encode()
                request = urllib.request.Request(url, data=payload, headers={
                    "Host": "8.8.8.8", "Origin": "https://8.8.8.8",
                    "Content-Type": "application/json",
                })
                with urllib.request.urlopen(request, timeout=3) as response:
                    self.assertEqual(json.load(response), {})
                    self.assertIn("Secure; HttpOnly; SameSite=Strict", response.headers["Set-Cookie"])
            finally:
                backend.shutdown()

    def test_picker_profile_routes_only_portal_address_outside_ipv4_tunnel(self):
        config = profiles.wireguard_config("vpn.example.test", 1, 2, "key", "peer", "192.0.2.42")
        line = next(line for line in config.splitlines() if line.startswith("AllowedIPs"))
        ipv4 = [ipaddress.ip_network(item) for item in line.split(" = ")[1].split(", ") if ":" not in item]
        self.assertEqual(sum(route.num_addresses for route in ipv4), 2**32 - 1)
        self.assertFalse(any(ipaddress.IPv4Address("192.0.2.42") in route for route in ipv4))


if __name__ == "__main__":
    unittest.main()
