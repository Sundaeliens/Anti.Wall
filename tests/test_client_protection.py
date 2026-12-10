from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from antigravity_guard import ClientProtection


class ProtectionTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.protection = ClientProtection(folder.name, Mock())

    def test_opt_in_and_failure_survive_restart_per_client(self):
        p = self.protection
        with patch("antigravity_guard.configured_app_path", return_value="client.exe"), \
                patch("antigravity_guard.guard_targets", return_value=(Path("helper.exe"),)), \
                patch("antigravity_guard.guard_matches", return_value=False), \
                patch("antigravity_guard.sync_guard", side_effect=OSError("cancelled")) as install:
            p.ensure("codex")
            install.assert_not_called()
            with self.assertRaises(OSError):
                p.enable("antigravity")
            reopened = ClientProtection(p.directory.parent, Mock())
            self.assertFalse(reopened.requested("codex"))
            self.assertTrue(reopened.requested("antigravity"))
            with self.assertRaises(OSError):
                reopened.ensure("antigravity")
            self.assertEqual(install.call_count, 2)

    def test_current_rules_skip_elevation_and_failed_removal_keeps_intent(self):
        p = self.protection
        with patch("antigravity_guard.configured_app_path", return_value="client.exe"), \
                patch("antigravity_guard.guard_targets", return_value=(Path("app.exe"),)), \
                patch("antigravity_guard.guard_matches", return_value=True), \
                patch("antigravity_guard.sync_guard") as sync:
            p.enable("claude")
            p.ensure("claude")
            sync.assert_not_called()
        with patch("antigravity_guard.clear_guard", side_effect=OSError):
            with self.assertRaises(OSError):
                p.disable("claude")
        self.assertTrue(p.requested("claude"))
        with patch("antigravity_guard.clear_guard") as remove:
            p.disable("claude")
            self.assertFalse(p.requested("claude"))
            p.disable("codex")  # Works even after resetting portable settings.
            self.assertEqual(remove.call_count, 2)
