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

    def test_reconnect_only_upgrade_keeps_guard_intent_after_cancel(self):
        p = self.protection
        with patch("antigravity_guard.clear_guard"), \
                patch("antigravity_guard.configured_app_path", return_value="client.exe"), \
                patch("antigravity_guard.guard_targets", return_value=(Path("client.exe"),)), \
                patch("antigravity_guard.guard_matches", return_value=False), \
                patch("antigravity_guard.sync_guard", side_effect=OSError("cancelled")):
            p.configure("codex", False, False, True)
            with self.assertRaises(OSError):
                p.configure("codex", True, False, True)
            reopened = ClientProtection(p.directory.parent, Mock())
            self.assertEqual(reopened.options("codex"), dict(guard=True, locked=False, reconnect=True))
            with self.assertRaises(OSError):
                reopened.ensure("codex")

    def test_corrupt_locked_marker_is_repaired_only_after_successful_reapply(self):
        p = self.protection
        p.directory.mkdir()
        marker = p.marker("codex")
        marker.write_bytes(b'{"locked":true}')
        with patch("antigravity_guard.configured_app_path", return_value="client.exe"), \
                patch("antigravity_guard.guard_targets", return_value=(Path("client.exe"),)), \
                patch("antigravity_guard.guard_matches", side_effect=[OSError("cancelled"), True]):
            with self.assertRaises(OSError):
                p.configure("codex", True, False, False)
            with self.assertRaises(ValueError):
                p.ensure("codex")
            p.configure("codex", True, False, False)
            self.assertEqual(p.options("codex"), dict(guard=True, locked=False, reconnect=False))


class ProtectionPathTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.main = Path(folder.name).resolve() / "client.exe"
        self.main.touch()
        self.helper = self.main.with_name("node_repl.exe")
        self.guard = ClientProtection(folder.name, Mock())
        self.notify = Mock()
        for name, value in (("monotonic", 0), ("configured_app_path", self.main),
                            ("guard_targets", (self.main,)), ("installed_helpers", ()),
                            ("guard_matches", True), ("sync_guard", None), ("clear_guard", None)):
            mock = patch("antigravity_guard." + name, return_value=value)
            setattr(self, name, mock.start())
            self.addCleanup(mock.stop)
        self.addCleanup(self.guard.close)

    def poll(self, at):
        self.monotonic.return_value = at
        self.guard.poll({}, self.notify)

    def test_new_image_notifies_once_only_for_verified_clients_and_rearms_on_reapply(self):
        p = self.guard
        p.configure("antigravity", False, False, True)
        p.enable("codex")
        self.poll(14)
        self.installed_helpers.assert_not_called()
        self.poll(15)
        self.poll(26)
        self.installed_helpers.assert_called_once_with("codex", self.main)
        self.notify.assert_not_called()
        self.installed_helpers.return_value = (self.helper,)
        self.poll(30)
        self.poll(80)
        self.assertEqual(self.installed_helpers.call_count, 2)
        self.notify.assert_called_once()
        self.assertEqual(self.notify.call_args.args[0], "codex")
        self.assertIn("重启", self.notify.call_args.args[1])
        self.assertIn("待校验", p.states()["codex"]["status"])
        self.guard_targets.assert_called_once()
        self.sync_guard.assert_not_called()
        self.guard_targets.return_value = (self.main, self.helper)
        p.ensure("codex")
        self.poll(95)
        self.assertIn("2 个程序", p.states()["codex"]["status"])
        self.installed_helpers.return_value = ()
        self.poll(110)  # Removing a stale helper alone does not reduce coverage.
        self.notify.assert_called_once()
        p.disable("codex")
        self.poll(125)
        self.assertEqual(self.installed_helpers.call_count, 4)

    def test_invalid_main_and_scan_failure_require_recheck_without_error_details(self):
        p = self.guard
        p.enable("codex")
        self.main.unlink()
        self.poll(15)
        self.installed_helpers.assert_not_called()
        self.assertIn("失效", p.states()["codex"]["status"])
        self.main.touch()
        p.ensure("codex")
        self.installed_helpers.side_effect = OSError("private path")
        self.poll(30)
        self.poll(60)
        self.assertEqual(self.notify.call_count, 2)
        self.assertIn("检查失败", p.states()["codex"]["status"])
        self.assertNotIn("private path", str(self.notify.call_args_list))
        self.sync_guard.assert_not_called()

    @patch("antigravity_guard.NodeLock")
    def test_port_rebind_preserves_drift_notice_and_lock_failure_takes_priority(self, factory):
        p = self.guard
        lock = factory.return_value
        lock.paths = (self.main,)
        lock.bound = None
        p.configure("codex", True, True, False)
        self.installed_helpers.return_value = (self.helper,)
        self.poll(15)
        lock.close.assert_not_called()
        self.assertEqual(lock.bind.call_count, 1)
        p.bind("codex", Mock())
        self.assertIn("待校验", p.states()["codex"]["status"])
        self.notify.assert_called_once()
        p.ensure("codex")
        lock.healthy.return_value = False
        self.poll(30)
        self.assertIn("节点锁异常", p.states()["codex"]["status"])
        self.assertEqual(self.notify.call_count, 2)
        self.installed_helpers.assert_called_once()
        lock.close.assert_called_once()
        self.assertTrue(p.options("codex")["locked"])
