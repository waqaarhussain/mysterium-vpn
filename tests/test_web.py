import tempfile
import subprocess
import shutil
from types import SimpleNamespace
from contextlib import nullcontext
import unittest
from pathlib import Path
from unittest.mock import patch
from mvg import main, network, web


class WebTests(unittest.TestCase):
    def test_public_ip_uses_acme_not_local_tls(self):
        config = web.caddyfile("8.8.8.8")
        self.assertIn("default_sni 8.8.8.8", config)
        self.assertIn("profile shortlived", config)
        self.assertIn("https://8.8.8.8", config)
        self.assertIn("https://acme-v02.api.letsencrypt.org/directory", config)
        self.assertIn("reverse_proxy 127.0.0.1:18443", config)
        self.assertNotIn("tls internal", config)
        with self.assertRaises(ValueError):
            web.caddyfile("192.168.1.1")

    def test_existing_hostname_supported(self):
        config = web.caddyfile("vpn.example.test")
        self.assertIn("https://vpn.example.test", config)
        self.assertNotIn("profile shortlived", config)

    def test_legacy_hosting_migrates_without_resuming_or_touching_other_slot(self):
        state = {"locations": {
            "1": {"type": "hosting", "country": "US", "city": "New York", "owner": "2"},
            "2": {"type": "residential", "country": "GB", "city": "", "owner": "3"},
        }}
        with tempfile.TemporaryDirectory() as directory, patch.object(main, "ROOT", Path(directory)), \
            patch.object(main, "pause_location") as pause, patch.object(main, "save_state") as save:
            main.residential_only(state)
            pause.assert_called_once_with("1")
            save.assert_called_once()
            self.assertEqual(state["locations"]["1"], {"type": "residential", "country": "US", "city": "", "owner": "2"})
            self.assertEqual(state["locations"]["2"]["city"], "")

    def test_city_migration_restarts_only_active_city_slots(self):
        state = {"locations": {
            "1": {"type": "residential", "country": "US", "city": "New York"},
            "2": {"type": "residential", "country": "GB", "city": ""},
            "3": {"type": "residential", "country": "CA", "city": "Toronto"},
        }}
        def response(*args, **kwargs):
            return SimpleNamespace(returncode=1 if "mvg-location@3.service" in args else 0)
        with tempfile.TemporaryDirectory() as directory, patch.object(main, "ROOT", Path(directory)), \
            patch.object(main, "systemctl", side_effect=response) as ctl, patch.object(main, "save_state") as save:
            main.residential_only(state)
            self.assertEqual([call.args for call in ctl.call_args_list], [
                ("is-active", "--quiet", "mvg-location@1.service"), ("stop", "mvg-location@1.service"),
                ("start", "mvg-location@1.service"), ("is-active", "--quiet", "mvg-location@3.service")
            ])
            self.assertEqual(save.call_count, 2)
            self.assertTrue(all(not loc["city"] for loc in state["locations"].values()))

    def test_worker_clears_old_city_setting(self):
        state = {"locations": {"1": {"type": "residential", "country": "US", "city": "New York"}}}
        with patch.object(network, "load_state", return_value=state), \
            patch.object(network, "slot_lock", return_value=nullcontext()), \
            patch.object(network, "clear_tunnels"), patch.object(network.signal, "signal"), \
            patch.object(network, "cli", side_effect=[KeyboardInterrupt, None]) as cli:
            with self.assertRaises(KeyboardInterrupt):
                network.worker(1)
            self.assertEqual(cli.call_args_list[0].args,
                             (1, "connect", "--country", "US", "--ip-type", "residential", "--city="))

    @unittest.skipUnless(shutil.which("node"), "Node is needed for the picker ordering regression test")
    def test_browser_country_options_alphabetical_by_visible_name(self):
        result = subprocess.run(("node", "tests/test_picker_ui.js"), capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_worker_rejects_legacy_hosting(self):
        with patch.object(network, "load_state", return_value={"locations": {"1": {"type": "hosting"}}}), \
            patch.object(network, "cli") as cli:
            with self.assertRaisesRegex(ValueError, "residential"):
                network.worker(1)
            cli.assert_not_called()
