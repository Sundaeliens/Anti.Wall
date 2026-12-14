"""Update recovery tests. No real client receives a window message."""

import ctypes
from ctypes import wintypes as w
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock, call, patch

from antigravity_clients import _PACKAGES
from antigravity_connection_watch import _bind
from antigravity_reconnect import (AutoReconnect, _Adopted, _Launch, _Replacement, _SECOND,
                                   _Windows, _fingerprint, _now, _same_install)


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        now = patch("antigravity_reconnect._now", return_value=101 * _SECOND)
        self.now = now.start()
        self.addCleanup(now.stop)
        self.worker = AutoReconnect()
        self.api = self.worker._api = Mock()
        self.api.image.return_value = Path(sys.executable)
        self.api.exit_time.return_value = 100 * _SECOND
        self.target = _Replacement(42, 101 * _SECOND, 7, False)
        self.api.replacement.return_value = self.target
        self.api.gone.return_value = False
        self.api.request_close.return_value = True
        self.old = Mock(pid=5, _handle=8)
        self.old.poll.return_value = 0
        self.handlers = Mock()
        self.worker.track("antigravity", self.old, sys.executable)
        self.active = {"antigravity": (sys.executable, 17897, 12)}

    def poll(self):
        self.worker.poll(self.active, self.handlers.prepare, self.handlers.launch, self.handlers.notify)

    def test_live_and_normal_exit_never_start_or_close_anything(self):
        self.old.poll.return_value = None
        self.poll()
        self.api.replacement.assert_not_called()
        self.old.poll.return_value = 0
        self.api.replacement.return_value = None
        self.poll()
        self.now.return_value += 121 * _SECOND
        self.api.replacement.return_value = self.target
        self.poll()
        self.assertFalse(self.worker._tracked)
        self.handlers.launch.assert_not_called()
        self.api.request_close.assert_not_called()

    def test_only_armed_presets_and_active_routes(self):
        self.worker.track("custom", self.old, sys.executable)
        self.active = {"custom": (sys.executable, 17900, 13)}
        self.poll()
        self.assertFalse(self.worker._tracked)
        self.api.replacement.assert_not_called()

    def test_close_once_wait_for_actual_exit_and_recheck_before_launch(self):
        self.poll()
        self.worker.track("antigravity", self.old, sys.executable)
        self.poll()
        self.api.request_close.assert_called_once_with(self.target)
        self.handlers.prepare.assert_called_once_with("antigravity")
        self.handlers.launch.assert_not_called()
        self.api.gone.return_value = True
        self.poll()
        self.poll()
        self.handlers.launch.assert_called_once_with("antigravity")
        self.assertEqual(self.handlers.prepare.call_args_list, [call("antigravity")] * 2)

    def test_disabled_after_close_cancels_relaunch(self):
        self.poll()
        self.active.clear()
        self.api.gone.return_value = True
        self.poll()
        self.handlers.launch.assert_not_called()

    def test_no_repeat_or_forced_close_when_window_stays_open(self):
        self.poll()
        self.now.return_value += 21 * _SECOND
        self.poll()
        self.api.gone.return_value = True
        self.poll()
        self.api.request_close.assert_called_once()
        self.handlers.launch.assert_not_called()
        self.assertFalse(self.worker._tracked)

    def test_prepare_must_succeed_before_both_close_and_relaunch(self):
        self.handlers.prepare.side_effect = ValueError("do not log any secrets")
        self.poll()
        self.api.request_close.assert_not_called()
        self.assertNotIn("secrets", self.handlers.notify.call_args.args[1])
        self.worker.track("antigravity", self.old, sys.executable)
        self.handlers.prepare.side_effect = [None, OSError()]
        self.poll()
        self.api.request_close.assert_called_once()
        self.api.gone.return_value = True
        self.poll()
        self.handlers.launch.assert_not_called()

    def test_no_close_when_verified_route_changes_during_prepare(self):
        already = _Replacement(42, self.target.born, 7, True)
        self.api.replacement.side_effect = [self.target, already, already]
        self.api.adopt.return_value = _Launch(_Adopted(42, 10, self.api), Path(sys.executable), ("new",))
        self.poll()
        self.poll()
        self.api.request_close.assert_not_called()
        self.api.adopt.assert_called_once_with(already, Path(sys.executable))
        self.assertEqual(self.handlers.prepare.call_count, 2)
        self.api.wait.return_value = 258
        self.poll()
        self.api.wait.assert_called_with(10, 0)
        self.worker.forget("antigravity")
        self.api.close.assert_called_once_with(10)

    def test_missing_path_during_update_is_tolerated_but_times_out(self):
        self.active["antigravity"] = (None, 17897, 12)
        self.poll()
        self.api.replacement.assert_not_called()
        self.assertIn("antigravity", self.worker._tracked)
        self.active["antigravity"] = (sys.executable, 17897, 12)
        self.poll()
        self.api.request_close.assert_called_once_with(self.target)
        self.worker.forget("antigravity")
        self.worker.track("antigravity", self.old, sys.executable)
        self.active["antigravity"] = (None, 17897, 12)
        self.now.return_value += 121 * _SECOND
        self.poll()
        self.assertFalse(self.worker._tracked)

    def test_no_second_close_if_update_repeats_immediately(self):
        self.poll()
        self.api.gone.return_value = True
        self.handlers.launch.side_effect = lambda c: self.worker.track(c, self.old, sys.executable)
        self.poll()
        self.poll()
        self.api.request_close.assert_called_once()
        self.assertFalse(self.worker._tracked)

    def test_no_window_never_close_and_report_timeout(self):
        self.api.replacement.return_value = _Replacement(42, self.target.born, 0, False)
        self.poll()
        self.now.return_value += 21 * _SECOND
        self.poll()
        self.api.request_close.assert_not_called()
        self.handlers.notify.assert_called_once()


class ReplacementTests(unittest.TestCase):
    def setUp(self):
        self.image = Path(sys.executable)
        self.route = self.image, 17897, 12
        self.tracked = _Launch(Mock(pid=1), self.image, ("old",), exited=100)
        self.api = Mock()
        self.api.processes.return_value = {20: (14, "Antigravity.exe"), 21: (20, "language_server.exe")}
        self.api.open_process.return_value = 4
        self.api.born.return_value = 110
        self.api.pin.side_effect = lambda pid, _handles: 90 + pid
        self.api.matches_image.return_value = True
        self.api.image.return_value = self.image
        self.api.arguments.return_value = []
        self.api.main_window.return_value = 81

    def inspect(self):
        return _Windows.replacement(self.api, "antigravity", self.tracked, self.route)

    def test_rejects_older_process_unrelated_install_and_worker(self):
        self.api.born.return_value = 99
        self.assertIsNone(self.inspect())
        self.api.born.return_value = 110
        self.api.matches_image.return_value = False
        self.assertIsNone(self.inspect())
        self.api.arguments.assert_not_called()
        self.api.matches_image.return_value = True
        self.api.arguments.return_value = ["--type=renderer"]
        self.assertIsNone(self.inspect())

    def test_manual_restart_needs_update_evidence_and_unique_window_process(self):
        self.tracked.fingerprint = _fingerprint(self.image)
        self.assertIsNone(self.inspect())
        self.api.arguments.return_value = ["--updated"]
        self.assertEqual(self.inspect(), _Replacement(20, 110, 81, False))
        self.api.processes.return_value[30] = (14, "Antigravity.exe")
        self.assertIsNone(self.inspect())

    def test_arg_or_matching_specific_core_connection_from_child(self):
        self.api.arguments.return_value = ["--proxy-server=http://127.0.0.1:17897"]
        self.assertTrue(self.inspect().proxied)
        self.api.connections.assert_not_called()
        self.api.arguments.return_value = ["--proxy-server=http://127.0.0.1:178970"]

        def observed(owners, cores, peers):
            self.assertIn(21, owners)
            self.assertEqual(cores, {12})
            peers[21, "127.0.0.1", 17897] = 12

        self.assertFalse(self.inspect().proxied)
        self.api.connections.side_effect = observed
        self.assertTrue(self.inspect().proxied)

    def test_wrong_creation_time_never_posts_to_reused_pid(self):
        self.assertFalse(_Windows.request_close(self.api, _Replacement(20, 109, 81, False)))
        self.api.post.assert_not_called()

    def test_versioned_change_allowed_only_within_known_install(self):
        with patch.dict(os.environ, LOCALAPPDATA=str(Path.cwd())):
            root = Path.cwd() / "AnthropicClaude"
            old = root / "app-1.0.0/claude.exe"
            self.assertTrue(_same_install("claude", old, root / "app-1.1.0/claude.exe"))
            self.assertFalse(_same_install("claude", old, root / "other/claude.exe"))
            self.assertFalse(_same_install("codex", old, root / "app-1.1.0/claude.exe"))

    def test_store_alias_requires_matching_package_family_and_desktop_image(self):
        with patch.dict(os.environ, LOCALAPPDATA=str(Path.cwd())):
            family, aliases = _PACKAGES["codex"]
            entry = Path.cwd() / "Microsoft/WindowsApps" / family / aliases[0]
            self.api.processes.return_value = {20: (14, "Codex.exe")}
            route = (entry, 17899, 123)
            self.assertEqual(_Windows.replacement(self.api, "codex", self.tracked, route).pid, 20)
            self.api.matches_image.assert_called_once_with(20, "codex", entry, family)
            self.api.matches_image.return_value = False
            self.assertIsNone(_Windows.replacement(self.api, "codex", self.tracked, route))


@unittest.skipUnless(os.name == "nt", "Windows process API")
class NativeTests(unittest.TestCase):
    def test_posts_close_only_to_own_message_only_window(self):
        api = _Windows()
        user = ctypes.WinDLL("user32")
        create = _bind(user, "CreateWindowExW", w.HWND, w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD,
                       ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                       w.HWND, w.HMENU, w.HINSTANCE, w.LPVOID)
        destroy = _bind(user, "DestroyWindow", w.BOOL, w.HWND)
        peek = _bind(user, "PeekMessageW", w.BOOL, ctypes.POINTER(w.MSG), w.HWND, w.UINT, w.UINT, w.UINT)
        hwnd = create(0, "STATIC", "", 0, 0, 0, 0, 0, -3, None, None, None)  # HWND_MESSAGE
        self.assertTrue(hwnd)
        self.addCleanup(destroy, hwnd)
        handle = api.open_process(0x1000, False, os.getpid())
        self.addCleanup(api.close, handle)
        target = _Replacement(os.getpid(), api.born(handle), hwnd, False)
        self.assertTrue(api.request_close(target))
        self.assertTrue(peek(ctypes.byref(w.MSG()), hwnd, 0x10, 0x10, 1))  # PM_REMOVE

    def test_only_read_own_short_lived_test_process(self):
        api = _Windows()
        started = _now()
        with subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()",
                               "a b", "--proxy-server=http://127.0.0.1:17897"],
                              stdin=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW) as child:
            try:
                handle = int(child._handle)
                target = _Replacement(child.pid, api.born(handle), 0, True)
                adopted = api.adopt(target, Path(sys.executable))
                self.addCleanup(api.close, adopted.process._handle)
                self.assertIsNone(adopted.process.poll())
                self.assertEqual(api.arguments(handle)[-2:], ["a b", "--proxy-server=http://127.0.0.1:17897"])
                self.assertEqual(api.image(handle).name.lower(), Path(sys.executable).name.lower())
                self.assertEqual(api.main_window(child.pid), 0)
            finally:
                child.communicate(timeout=10)
            self.assertEqual(child.returncode, 0)
            self.assertEqual(adopted.process.poll(), 0)
            self.assertEqual(api.exit_time(adopted.process), api.exit_time(child))
            self.assertGreaterEqual(api.exit_time(child), started)


if __name__ == "__main__":
    unittest.main()
