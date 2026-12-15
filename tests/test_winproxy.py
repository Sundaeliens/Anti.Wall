import ctypes as ct
from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import antigravity_winproxy as wp


class _FakeLAN:
    def __init__(self):
        self.current = wp._Settings(9, "inactive.example:80", "printer", "")
        self.writes = []
        self.after_write = None

    def read(self):
        return self.current

    def write(self, value):
        self.current = value
        self.writes.append(value)
        if self.after_write:
            callback, self.after_write = self.after_write, None
            callback()


class SystemProxyTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "config"
        self.lan = _FakeLAN()
        self.proxy = wp.WinProxy(self.path, self.lan)

    def test_read_and_empty_shutdown_do_not_create_anything(self):
        self.assertFalse(self.proxy.owns())
        self.assertFalse(self.proxy.conflict())
        self.assertFalse(self.proxy.recover())
        self.assertFalse(self.proxy.disable())
        self.assertFalse(self.path.exists())
        self.assertEqual(self.lan.writes, [])

    def test_bypass_and_port_change_restore_original_including_auto_detection(self):
        before = self.lan.current
        self.proxy.enable(17900, [" *.corp.test ", "10.*", "*.CORP.TEST", "内部.local"])
        self.assertTrue(self.proxy.owns())
        self.assertFalse(self.proxy.conflict())
        value = self.lan.current
        self.assertEqual((value.server, value.flags, value.pac), ("127.0.0.1:17900", 3, ""))
        entries = value.bypass.split(";")
        self.assertTrue({"<local>", "[::1]", "localhost", "127.*", "10.*", "192.168.*",
                         "172.16.*", "172.31.*", "*.corp.test", "内部.local"}.issubset(entries))
        self.assertNotIn("172.32.*", entries)
        self.assertEqual(len(entries), len({e.lower() for e in entries}))
        self.proxy.enable(17901, [])
        self.proxy.enable(17901, [])
        self.assertEqual(len(self.lan.writes), 2)
        self.assertEqual(self.lan.current.server, "127.0.0.1:17901")
        self.assertTrue(self.proxy.disable())
        self.assertEqual(self.lan.current, before)
        self.assertFalse(self.proxy.owns())

    def test_manual_and_pac_require_confirmation_and_survive_restart(self):
        for flags in (3, 5, 15):
            with self.subTest(flags=flags):
                old = wp._Settings(flags, "http=old:8118;https=old:8888", "localhost;公司",
                                   "https://pac.example/config?private=1")
                self.lan.current = old
                self.assertTrue(self.proxy.conflict())
                with self.assertRaises(wp.ProxyConflict):
                    self.proxy.enable(17900, [])
                self.assertEqual(self.lan.current, old)
                self.proxy.enable(17900, [], takeover=True)
                if wp.os.name == "nt":
                    self.assertNotIn(b"private=1", self.proxy._path.read_bytes())
                restart = wp.WinProxy(self.path, self.lan)
                self.assertTrue(restart.recover())
                self.assertEqual(self.lan.current, old)
                self.assertFalse(restart.recover())

    def test_external_edit_even_to_bypass_alone_is_not_overwritten(self):
        self.proxy.enable(17900, [])
        external = replace(self.lan.current, bypass="different")
        self.lan.current = external
        self.assertFalse(self.proxy.owns())
        self.assertTrue(self.proxy.conflict())
        self.assertFalse(self.proxy.recover())
        self.assertEqual(self.lan.current, external)
        self.assertEqual(len(self.lan.writes), 1)

    def test_external_disable_prevents_silent_reenable_during_bypass_update(self):
        self.proxy.enable(17900, [])
        self.lan.current = replace(self.lan.current, flags=1)
        self.assertTrue(self.proxy.conflict())
        with self.assertRaises(wp.ProxyConflict):
            self.proxy.enable(17900, ["intra.example"])
        self.assertFalse(self.proxy.disable())
        self.assertEqual(len(self.lan.writes), 1)

    def test_race_before_first_write_does_not_roll_back_an_external_setting(self):
        with patch.object(self.lan, "read", side_effect=[self.lan.current, wp._target(17900, [])]):
            with self.assertRaises(wp.ProxyConflict):
                self.proxy.enable(17900, [])
        self.assertEqual(self.lan.writes, [])
        self.assertFalse(self.proxy.owns())

    def test_second_takeover_uses_new_external_proxy_as_baseline(self):
        self.proxy.enable(17900, [])
        external = wp._Settings(3, "127.0.0.1:7897", "other", "")
        self.lan.current = external
        with self.assertRaises(wp.ProxyConflict):
            self.proxy.enable(17900, [])
        self.proxy.enable(17900, [], takeover=True)
        self.assertTrue(self.proxy.disable())
        self.assertEqual(self.lan.current, external)

    def test_no_system_write_if_backup_fails(self):
        with patch.object(wp, "atomic_write", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.proxy.enable(17900, [])
        self.assertEqual(self.lan.writes, [])

    def test_failed_notification_rolls_back_initial_and_updated_settings(self):
        def fail():
            raise OSError("notify failed")

        original = self.lan.current
        self.lan.after_write = fail
        with self.assertRaises(OSError):
            self.proxy.enable(17900, [])
        self.assertEqual(self.lan.current, original)
        self.assertFalse(self.proxy.owns())
        self.proxy.enable(17900, [])
        self.lan.after_write = fail
        with self.assertRaises(OSError):
            self.proxy.enable(17901, [])
        self.assertTrue(self.proxy.owns())
        self.assertEqual(self.lan.current.server, "127.0.0.1:17900")
        self.proxy.disable()
        self.assertEqual(self.lan.current, original)

    def test_crash_during_port_switch_has_recovery_record(self):
        original = self.lan.current
        self.proxy.enable(17900, [])

        def crash():
            raise SystemExit

        self.lan.after_write = crash
        with self.assertRaises(SystemExit):
            self.proxy.enable(17901, [])
        self.assertTrue(wp.WinProxy(self.path, self.lan).recover())
        self.assertEqual(self.lan.current, original)

    def test_external_write_during_verification_is_preserved(self):
        external = wp._Settings(3, "127.0.0.1:7897", "", "")
        self.lan.after_write = lambda: setattr(self.lan, "current", external)
        with self.assertRaises(RuntimeError):
            self.proxy.enable(17900, [])
        self.assertEqual(self.lan.current, external)
        self.assertFalse(self.proxy.owns())

    def test_invalid_values_do_not_write(self):
        for port, bypass in [(0, []), (65536, []), (17900, ["*"]), (17900, ["*.corp;*"]),
                             (17900, ["*.corp\x00"]), (17900, ["<ip>"]), (17900, "localhost")]:
            with self.subTest(port=port, bypass=bypass), self.assertRaises(ValueError):
                self.proxy.enable(port, bypass)
        self.assertEqual(self.lan.writes, [])
        self.assertFalse(self.path.exists())


class WindowsAdapterTests(unittest.TestCase):
    def test_wininet_lan_only_and_notifies_without_real_changes(self):
        # Construct without loading any native library. Never write real settings.
        api = object.__new__(wp._WinInet)
        api._check_per_user = MagicMock()
        calls = []
        expected = wp._Settings(3, "127.0.0.1:17900", "<local>", "")

        def capture(handle, option, data, size):
            calls.append(option)
            self.assertIsNone(handle)
            if data is not None:
                args = ct.cast(data, ct.POINTER(wp._Options)).contents
                self.assertIsNone(args.connection)
                self.assertEqual(args.size, size)
                entries = args.options[:args.count]
                self.assertEqual([e.option for e in entries], [1, 2, 3, 4])
                self.assertEqual(entries[0].value.number, 3)
                self.assertEqual([ct.wstring_at(e.value.string) for e in entries[1:]],
                                 [expected.server, expected.bypass, expected.pac])
            return True

        api.set_option = capture
        api.write(expected)
        self.assertEqual(calls, [75, 39, 37])

    def test_machine_policy_refuses_write(self):
        api = object.__new__(wp._WinInet)
        api.set_option = MagicMock()
        with patch.object(wp, "winreg", MagicMock()) as reg:
            reg.QueryValueEx.return_value = (0, 4)
            with self.assertRaises(RuntimeError):
                api.write(wp._target(17900, []))
        api.set_option.assert_not_called()

    def test_startup_is_opt_in_current_user_only_and_quotes_frozen_path(self):
        path = r"C:\Apps With Spaces\Anti.Wall.exe"
        with patch.object(wp, "winreg", MagicMock()) as reg, \
                patch.object(wp.sys, "frozen", True, create=True), \
                patch.object(wp.sys, "executable", path):
            reg.QueryValueEx.side_effect = FileNotFoundError
            self.assertFalse(wp.autostart_enabled())
            wp.set_autostart(False)
            reg.DeleteValue.assert_not_called()
            reg.SetValueEx.assert_not_called()
            reg.CreateKeyEx.assert_not_called()
            wp.set_autostart(True)
            reg.CreateKeyEx.assert_called_once_with(reg.HKEY_CURRENT_USER, wp._RUN_KEY,
                                                   0, reg.KEY_SET_VALUE)
            command = f'"{path}" --tray'
            self.assertEqual(reg.SetValueEx.call_args.args[1:], ("Anti.Wall", 0, reg.REG_SZ, command))
            reg.QueryValueEx.side_effect = None
            reg.QueryValueEx.return_value = ("other.exe", reg.REG_SZ)
            wp.set_autostart(False)
            reg.DeleteValue.assert_not_called()
            reg.QueryValueEx.return_value = (command, reg.REG_SZ)
            self.assertTrue(wp.autostart_enabled())
            wp.set_autostart(False)
            reg.DeleteValue.assert_called_once()


if __name__ == "__main__":
    unittest.main()
