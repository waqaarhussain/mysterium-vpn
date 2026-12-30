import contextlib
import io
import ipaddress
import json
import re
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
        self.password = "test-shared-password"
        picker.save(picker.password_config("192.0.2.1", self.password))

    def login(self, token=None, password=None):
        return self.control.handle("login", token, {
            "password": self.password if password is None else password})["token"]

    def test_password_only_login_and_new_devices_appear_in_existing_browser(self):
        with patch.object(picker, "load_state", return_value=self.state), patch.object(
            picker, "command", return_value=SimpleNamespace(returncode=1)
        ):
            for operation, body in (("devices", {}), ("locations", {}),
                                    ("connect", {"device": "2"}), ("disconnect", {"device": "2"})):
                with self.assertRaises(PermissionError):
                    self.control.handle(operation, None, body)
            with self.assertRaises(PermissionError):
                self.login(password="not-the-password")
            token = self.login()
            self.assertEqual([d["name"] for d in self.control.handle("devices", token, {})["devices"]],
                             ["iPhone", "iPad"])
            self.state["clients"]["4"] = "Living Room"
            self.assertTrue(self.control.handle("devices", token, {})["devices"][-1]["needs_setup"])
            self.state["locations"]["3"] = {"owner": "4", "type": "residential", "country": "GB", "city": ""}
            self.assertEqual([d["name"] for d in self.control.handle("devices", token, {})["devices"]],
                             ["iPhone", "iPad", "Living Room"])
            with self.assertRaises(ValueError):
                self.control.handle("disconnect", token, {"device": "unknown"})

    def test_multiple_browsers_logout_rotation_and_revoke(self):
        one, two = self.login(), self.login()
        self.assertNotEqual(one, two)
        replacement = self.login(token=one)
        self.assertNotEqual(one, replacement)
        with self.assertRaises(PermissionError):
            self.control.authenticate(one, "devices", {})
        self.assertEqual(self.control.authenticate(two, "devices", {}), "admin")
        self.assertEqual(self.control.handle("logout", two, {}), {"token": ""})
        with self.assertRaises(PermissionError):
            self.control.authenticate(two, "devices", {})
        self.assertEqual(self.control.authenticate(replacement, "devices", {}), "admin")
        picker.revoke()
        with self.assertRaises(PermissionError):
            self.control.authenticate(replacement, "devices", {})
        self.assertIsNotNone(self.login())

    def test_expired_sessions_and_persisted_hashed_tokens(self):
        token = self.login()
        config = picker.settings()
        self.assertNotIn(self.password, json.dumps(config))
        self.assertNotIn(token, json.dumps(config))
        self.assertIn(picker.digest(token), config["sessions"])
        with patch.object(picker.time, "time", return_value=config["sessions"][picker.digest(token)]["expires"] + 1):
            with self.assertRaises(PermissionError):
                self.control.authenticate(token, "devices", {})

    def test_legacy_pairing_and_pin_fail_closed_until_vps_password_reset(self):
        legacy_token = "a" * 32
        old = {"address": "192.0.2.1", "salt": "ab" * 16,
               "pin": "legacy-pin-hash", "invites": {picker.digest("b" * 32): {"owner": "admin", "expires": 9e9}},
               "sessions": {picker.digest(legacy_token): {"owner": "2", "admin_grant": "trusted", "expires": 9e9}},
               "trusted_devices": {"2": "trusted"}}
        picker.save(old)
        with self.assertRaisesRegex(PermissionError, "picker-password"):
            self.control.handle("devices", legacy_token, {})
        with self.assertRaisesRegex(PermissionError, "picker-password"):
            self.login()
        with self.assertRaises(ValueError):
            self.control.handle("pair", None, {"code": "b" * 32})
        with self.assertRaises(ValueError):
            self.control.handle("admin", legacy_token, {"pin": "1234"})
        with patch.object(picker, "getpass", side_effect=[self.password, self.password]), patch.object(
            picker, "load_state", return_value=self.state
        ):
            picker.set_password()
        config = picker.settings()
        self.assertEqual(config["address"], old["address"])
        for key in ("pin", "invites", "trusted_devices"):
            self.assertNotIn(key, config)
        with self.assertRaises(PermissionError):
            self.control.handle("devices", legacy_token, {})
        self.assertIsNotNone(self.login())

    def test_password_reset_requires_matching_strong_password_and_revokes_sessions(self):
        token = self.login()
        with patch.object(picker, "getpass", return_value="seven77"):
            with self.assertRaisesRegex(ValueError, "8 to 128"):
                picker.set_password()
        with patch.object(picker, "getpass", side_effect=["new-long-password", "different-password"]):
            with self.assertRaisesRegex(ValueError, "do not match"):
                picker.set_password()
        self.assertEqual(self.control.authenticate(token, "devices", {}), "admin")
        with patch.object(picker, "getpass", return_value="A!bC7$xy"), patch.object(
            picker, "load_state", return_value=self.state
        ):
            picker.set_password()
        with self.assertRaises(PermissionError):
            self.control.authenticate(token, "devices", {})
        with self.assertRaises(PermissionError):
            self.login()
        self.assertTrue(self.login(password="A!bC7$xy"))

    def test_login_rate_limit_is_persistent_and_does_not_block_existing_sessions(self):
        token = self.login()
        for _ in range(picker.LOGIN_ATTEMPTS):
            with self.assertRaisesRegex(PermissionError, "Invalid"):
                self.login(password="not-the-password")
        self.assertEqual(self.control.authenticate(token, "devices", {}), "admin")
        with self.assertRaisesRegex(PermissionError, "Too many"):
            self.login()
        with patch.object(picker.time, "time", return_value=picker.settings()["login_retry"] + 1):
            self.assertTrue(self.login())
        self.assertNotIn("login_retry", picker.settings())

    def test_shared_password_migration_preserves_existing_admin_devices_and_profile_state(self):
        old_session = "a" * 32
        config = picker.settings()
        config["auth_version"] = 2
        config.pop("device_access")
        config["sessions"] = {picker.digest(old_session): {"expires": 9e9}}
        old_password_hash, old_salt = config["password"], config["salt"]
        old_state = json.dumps(self.state)
        picker.save(config)
        with patch.object(picker, "load_state", return_value=self.state), patch.object(
            picker, "command", return_value=SimpleNamespace(returncode=1)
        ):
            with self.assertRaises(PermissionError):
                self.control.handle("devices", old_session, {})
            config = picker.settings()
            self.assertEqual(config["auth_version"], 3)
            self.assertEqual(config["password"], old_password_hash)
            self.assertEqual(config["salt"], old_salt)
            self.assertEqual(config["device_access"], {"2": {"role": "admin"}, "3": {"role": "admin"}})
            self.assertEqual(picker.device_role(self.state, "2"), "admin")
            admin = self.login()
            response = self.control.handle("devices", admin, {})
            self.assertTrue(response["admin"])
            self.assertEqual([device["id"] for device in response["devices"]], ["2", "3"])
        self.assertEqual(json.dumps(self.state), old_state)

    def test_device_password_only_controls_assigned_slot_even_with_forged_fields(self):
        first = picker.configure_device_access(self.state, "2", admin=False)
        second = picker.configure_device_access(self.state, "3", admin=False)
        self.assertEqual(len(first), 8)
        self.assertEqual(len(second), 8)
        self.assertNotEqual(first, second)
        stored = json.dumps(picker.settings())
        self.assertNotIn(first, stored)
        self.assertNotIn(second, stored)
        self.state["clients"]["4"] = "Not configured"
        admin, one, two = self.login(), self.login(password=first), self.login(password=second)
        with patch.object(picker, "load_state", return_value=self.state), patch.object(
            picker, "command", return_value=SimpleNamespace(returncode=1)
        ), patch.object(self.control.pool, "submit") as submit:
            admin_data = self.control.handle("devices", admin, {})
            self.assertTrue(admin_data["admin"])
            self.assertEqual([d["id"] for d in admin_data["devices"]], ["2", "3", "4"])
            self.assertTrue(admin_data["devices"][-1]["needs_setup"])
            for token, owner, other in ((one, "2", "3"), (two, "3", "2")):
                data = self.control.handle("devices", token, {"admin": True, "owner": "admin"})
                self.assertFalse(data["admin"])
                self.assertEqual([d["id"] for d in data["devices"]], [owner])
                for operation in ("connect", "disconnect"):
                    with self.assertRaisesRegex(PermissionError, "assigned device"):
                        self.control.handle(operation, token, {"device": other, "admin": True,
                                                               "owner": "admin", "country": "GB"})
                    with self.assertRaises(PermissionError):
                        self.control.handle(operation, token, {"device": "4"})
            submit.assert_not_called()
            self.assertEqual(self.control.handle("connect", one, {"device": "2", "country": "GB"}),
                             {"accepted": True})
            self.assertEqual(submit.call_args.args[1:4], ("2", "1", "connect"))
            self.assertEqual(self.control.handle("disconnect", two, {"device": "3"}), {"accepted": True})
            self.assertEqual(submit.call_args.args[1:4], ("3", "2", "disconnect"))
            # A disappearing slot cannot transfer access to another device.
            del self.state["locations"]["2"]
            with self.assertRaisesRegex(PermissionError, "no longer registered"):
                self.control.handle("devices", two, {})

    def test_device_reset_and_promotion_revoke_only_that_devices_sessions(self):
        first = picker.configure_device_access(self.state, "2", admin=False)
        second = picker.configure_device_access(self.state, "3", admin=False)
        admin, one, two = self.login(), self.login(password=first), self.login(password=second)
        original = picker.settings()["device_access"]["2"]
        self.assertIsNone(picker.configure_device_access(self.state, "2", admin=False))
        self.assertEqual(picker.settings()["device_access"]["2"], original)
        replacement = picker.configure_device_access(self.state, "2", admin=False, reset=True)
        self.assertNotIn(replacement, (first, second))
        with self.assertRaises(PermissionError):
            self.control.authenticate(one, "devices", {})
        with self.assertRaises(PermissionError):
            self.login(password=first)
        self.assertEqual(self.control.authenticate(admin, "devices", {}), "admin")
        self.assertEqual(self.control.authenticate(two, "devices", {}), "3")
        new_session = self.login(password=replacement)
        self.assertEqual(self.control.authenticate(new_session, "devices", {}), "2")
        picker.configure_device_access(self.state, "2", admin=True)
        self.assertEqual(picker.settings()["device_access"]["2"], {"role": "admin"})
        with self.assertRaises(PermissionError):
            self.control.authenticate(new_session, "devices", {})
        with self.assertRaises(PermissionError):
            self.login(password=replacement)
        self.assertEqual(self.control.authenticate(admin, "devices", {}), "admin")
        self.assertEqual(self.control.authenticate(two, "devices", {}), "3")

    def test_admin_password_rotation_preserves_device_passwords_and_rejects_collisions(self):
        password = picker.configure_device_access(self.state, "2", admin=False)
        device_session = self.login(password=password)
        admin_session = self.login()
        original = picker.settings()["device_access"]["2"]
        with patch.object(picker, "getpass", return_value=password), patch.object(
            picker, "load_state", return_value=self.state
        ):
            with self.assertRaisesRegex(ValueError, "different from every device"):
                picker.set_password()
        self.assertEqual(self.control.authenticate(device_session, "devices", {}), "2")
        self.assertEqual(self.control.authenticate(admin_session, "devices", {}), "admin")
        with patch.object(picker, "getpass", return_value="new-admin-password"), patch.object(
            picker, "load_state", return_value=self.state
        ):
            picker.set_password()
        self.assertEqual(picker.settings()["device_access"]["2"], original)
        for token in (admin_session, device_session):
            with self.assertRaises(PermissionError):
                self.control.authenticate(token, "devices", {})
        self.assertEqual(self.control.authenticate(self.login(password=password), "devices", {}), "2")
        self.assertEqual(self.control.authenticate(self.login(password="new-admin-password"), "devices", {}), "admin")

    def test_random_generator_retries_if_password_collides_with_admin_or_another_device(self):
        admin_password = "ABCDEFGH"
        picker.save(picker.password_config("192.0.2.1", admin_password))
        first_password = "JKMNPQRS"
        second_password = "TUVWXYZ2"
        with patch.object(picker.secrets, "choice", side_effect=list(admin_password + first_password)):
            self.assertEqual(picker.configure_device_access(self.state, "2", admin=False), first_password)
        with patch.object(picker.secrets, "choice", side_effect=list(first_password + second_password)):
            self.assertEqual(picker.configure_device_access(self.state, "3", admin=False), second_password)
        for password, owner in ((admin_password, "admin"), (first_password, "2"), (second_password, "3")):
            self.assertEqual(self.control.authenticate(self.login(password=password), "devices", {}), owner)

    def test_vps_helper_device_password_reset_shows_new_password_only(self):
        password = picker.configure_device_access(self.state, "2", admin=False)
        before = self.login(password=password)
        output = io.StringIO()
        with contextlib.redirect_stdout(output), patch("builtins.input", side_effect=["2", "y"]):
            main.reset_device_password(self.state)
        replacement = re.search(r"shown once\): (\w+)", output.getvalue()).group(1)
        self.assertEqual(len(replacement), 8)
        self.assertNotEqual(replacement, password)
        self.assertEqual(self.control.authenticate(self.login(password=replacement), "devices", {}), "2")
        with self.assertRaises(PermissionError):
            self.control.authenticate(before, "devices", {})

    def test_new_admin_selection_uses_existing_shared_password_without_minting_secret(self):
        output = io.StringIO()
        def provision(state, number, name, apple_tv=False):
            state["clients"][number] = name
            state["locations"]["3"] = {"owner": number, "type": "residential", "country": "GB", "city": ""}
        with contextlib.redirect_stdout(output), patch("builtins.input", side_effect=["New admin", "y"]), patch.object(
            main, "provision_device", side_effect=provision
        ):
            main.new_device(self.state)
        self.assertEqual(picker.device_role(self.state, "4"), "admin")
        self.assertEqual(picker.settings()["device_access"]["4"], {"role": "admin"})
        self.assertIn("Picker access: Admin", output.getvalue())
        self.assertNotIn("shown once", output.getvalue())
        self.assertNotIn(self.password, output.getvalue())
        self.assertEqual(self.control.authenticate(self.login(), "devices", {}), "admin")

    def test_existing_admin_device_registration_keeps_access_and_profile(self):
        picker.configure_device_access(self.state, "2", admin=True)
        output = io.StringIO()
        with contextlib.redirect_stdout(output), patch("builtins.input", side_effect=["iPhone", ""]) as prompt, patch.object(
            main, "provision_device"
        ) as provision:
            main.new_device(self.state)
            self.assertIn("[Y/n]", prompt.call_args.args[0])
            provision.assert_called_once_with(self.state, "2", "iPhone", apple_tv=False)
        self.assertEqual(picker.device_role(self.state, "2"), "admin")
        self.assertIn("Picker access: Admin", output.getvalue())
        self.assertNotIn("shown once", output.getvalue())
        self.assertNotIn(self.password, output.getvalue())

    def test_new_device_creates_one_device_password_and_reuses_existing_profile(self):
        target = {"type": "residential", "country": "GB", "city": ""}
        profile = self.path / "4" / "wireguard.conf"
        profile.parent.mkdir()
        profile.write_text("[Interface]\nPrivateKey = test\n")
        output = io.StringIO()
        with contextlib.redirect_stdout(output), patch("builtins.input", side_effect=["Living room", "n", "Living room", ""]) as prompt, patch.object(
            main, "initial_device_target", return_value=target
        ) as authorize, patch.object(main.profiles, "pair_dir", return_value=profile.parent), patch.object(
            main.profiles, "sync_profiles"
        ), patch.object(main, "save_state") as save, patch.object(main, "execute") as qr, patch.object(
            picker, "print_url"
        ) as url:
            main.new_device(self.state)
            main.new_device(self.state)
            self.assertEqual(prompt.call_count, 4)
            self.assertEqual(self.state["clients"]["4"], "Living room")
            self.assertEqual(self.state["locations"]["3"]["owner"], "4")
            authorize.assert_called_once_with(3)
            save.assert_called_once()
            self.assertEqual(qr.call_args.args[:3], ("qrencode", "-t", "UTF8"))
            self.assertEqual(qr.call_args.kwargs["data"], "[Interface]\nPrivateKey=test\n")
            self.assertEqual(url.call_count, 2)
        passwords = re.findall(r"Device-only picker password .*?shown once\): (\w+)", output.getvalue())
        self.assertEqual(len(passwords), 1)
        self.assertEqual(len(passwords[0]), 8)
        self.assertEqual(self.control.authenticate(self.login(password=passwords[0]), "devices", {}), "4")
        self.assertEqual(picker.device_role(self.state, "4"), "device")
        self.assertIn("Device-only picker password unchanged", output.getvalue())
        self.assertNotIn(self.password, output.getvalue())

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
        self.assertIn("Apple TV HTTPS profile install link (valid for 10 minutes): " + url, output.getvalue())
        self.assertEqual(output.getvalue().count("Shared picker: https://vpn.example.test/picker/"), 2)
        self.assertNotIn("#pair=", output.getvalue())
        self.assertNotIn("WireGuard profile", output.getvalue())
        passwords = re.findall(r"Device-only picker password .*?shown once\): (\w+)", output.getvalue())
        self.assertEqual(len(passwords), 1)
        self.assertEqual(self.control.authenticate(self.login(password=passwords[0]), "devices", {}), "4")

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
        token = self.login()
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
        device_password = picker.configure_device_access(self.state, "2", admin=False)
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
                    self.assertIn(b"/picker/app-device-access-v7.js", html)
                    self.assertIn(b"/picker/style-compact-v1.css", html)
                    self.assertNotIn(b"Manage devices", html)
                    self.assertIn(b'<h2 class="device-name">', html)
                    self.assertIn(b'class="device-meta"', html)
                    self.assertIn(b'<form class="device-controls">', html)
                    self.assertIn(b'aria-label="Country"', html)
                    self.assertNotIn(b'name="city"', html)
                    self.assertIn(b'id="login-form"', html)
                    self.assertNotIn(b"Pair this browser", html)
                    self.assertNotIn(b"admin-pair-form", html)
                    self.assertIn("frame-ancestors 'none'", page.headers["Content-Security-Policy"])

                with urllib.request.urlopen(origin + "/picker/app-device-access-v7.js", context=trusted) as asset:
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
                    post("login", {"password": self.password}, sender="https://outside.example")
                self.assertEqual(rejected.exception.code, 403)
                with post("login", {"password": self.password}) as response:
                    self.assertEqual(json.load(response), {})
                    session = response.headers["Set-Cookie"]
                    self.assertIn("HttpOnly; SameSite=Strict", session)
                with post("devices", {}, cookie=session.split(";")[0]) as response:
                    data = json.load(response)
                    self.assertTrue(data["admin"])
                    self.assertEqual([device["name"] for device in data["devices"]], ["iPhone", "iPad"])
                with post("login", {"password": device_password, "admin": True, "owner": "admin"}) as response:
                    only = response.headers["Set-Cookie"].split(";")[0]
                with post("devices", {"admin": True}, cookie=only) as response:
                    data = json.load(response)
                    self.assertFalse(data["admin"])
                    self.assertEqual([device["name"] for device in data["devices"]], ["iPhone"])
                with self.assertRaises(urllib.error.HTTPError) as rejected:
                    post("disconnect", {"device": "3"}, cookie=only)
                self.assertEqual(rejected.exception.code, 403)
                with post("logout", {}, cookie=session.split(";")[0]) as response:
                    self.assertIn("Max-Age=0", response.headers["Set-Cookie"])
                with self.assertRaises(urllib.error.HTTPError) as rejected:
                    post("devices", {}, cookie=session.split(";")[0])
                self.assertEqual(rejected.exception.code, 403)
                with self.assertRaises(urllib.error.HTTPError) as rejected:
                    post("pair", {"code": "a" * 32})
                self.assertEqual(rejected.exception.code, 404)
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
                url = f"http://127.0.0.1:{backend.server_port}/picker/api/login"
                payload = json.dumps({"password": self.password}).encode()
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
