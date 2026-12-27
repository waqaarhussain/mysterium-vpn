import tempfile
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
            "2": {"type": "residential", "country": "GB", "city": "London", "owner": "3"},
        }}
        with tempfile.TemporaryDirectory() as directory, patch.object(main, "ROOT", Path(directory)), \
            patch.object(main, "pause_location") as pause, patch.object(main, "save_state") as save:
            main.residential_only(state)
            pause.assert_called_once_with("1")
            save.assert_called_once()
            self.assertEqual(state["locations"]["1"], {"type": "residential", "country": "US", "city": "", "owner": "2"})
            self.assertEqual(state["locations"]["2"]["city"], "London")

    def test_worker_rejects_legacy_hosting(self):
        with patch.object(network, "load_state", return_value={"locations": {"1": {"type": "hosting"}}}), \
            patch.object(network, "cli") as cli:
            with self.assertRaisesRegex(ValueError, "residential"):
                network.worker(1)
            cli.assert_not_called()
