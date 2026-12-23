"""Exercise the three built-ins with synthetic installs, no elevated policy writes."""
from contextlib import ExitStack
import os
from pathlib import Path
from queue import Queue
import tempfile
import unittest
from unittest.mock import Mock, patch

from antigravity_clients import ClientStillRunning
from antigravity_guard import ClientProtection
from antigravity_guard_targets import current_entry, guard_targets, same_install, _updated_entry
from antigravity_node_picker import serve
from antigravity_reconnect import AutoReconnect, RecoveryGate, _Launch, _Replacement, _SECOND, _fingerprint
from antigravity_routes import ClientRoutes, CLIENT_PORTS
from antigravity_subscriptions import SubscriptionStore


class FakeLock:
    def __init__(self, client, paths):
        self.paths, self.bound = tuple(paths), None
        self.events = []
        self.alive = True

    def healthy(self):
        return self.alive

    def close(self):
        self.events.append("closed")
        self.alive = False
        self.bound = None

    def bind(self, process):
        self.events.append(("bind", process))
        self.bound = process

    def refresh(self, paths, process):
        self.events.append(("refresh", process))
        self.paths, self.bound = tuple(paths), process


class UpdateGuardTests(unittest.TestCase):
    def setUp(self):
        stack = self.enterContext(ExitStack())
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        stack.enter_context(patch.dict(os.environ, LOCALAPPDATA=str(self.root), APPDATA=str(self.root)))
        self.clock = stack.enter_context(patch("antigravity_guard.monotonic", return_value=0))
        self.now = stack.enter_context(patch("antigravity_reconnect._now", return_value=110 * _SECOND))
        self.paths = {}
        stack.enter_context(patch("antigravity_guard.configured_app_path", side_effect=self.paths.get))
        stack.enter_context(patch("antigravity_guard_targets._package_main", side_effect=self.paths.get))
        self.changed = stack.enter_context(patch("antigravity_guard.package_changed",
                                                 side_effect=lambda c, p: p != self.paths[c]))
        self.create = stack.enter_context(patch("antigravity_guard.NodeLock", side_effect=FakeLock))
        self.clear = stack.enter_context(patch("antigravity_guard.clear_guard"))
        self.guard = ClientProtection(self.root, Mock())
        stack.callback(self.guard.close)
        self.routes = ClientRoutes(Mock(data_dir=self.root))
        self.routes.entries = [{"id": "alpha", "name": "first"}, {"id": "beta", "name": "other"}]
        self.routes.catalog = {"first": ["one", "two"], "other": ["one"]}
        self.commands = Queue()
        self.gate = RecoveryGate(self.routes, self.guard, self.commands)
        self.warn, self.notice, self.launch = Mock(), Mock(), Mock()
        self.worker = AutoReconnect(gate=self.gate, warn=self.warn)
        self.api = self.worker._api = Mock()
        self.api.exit_time.return_value = 100 * _SECOND
        self.api.gone.return_value = False
        self.api.request_close.return_value = True
        self.running = stack.enter_context(patch("antigravity_reconnect.app_running", return_value=False))
        self.active = {}

    def install(self, client, version):
        if client == "antigravity":
            path = self.root / "Programs/Antigravity/Antigravity.exe"
            helper = path.parent / "resources/bin/language_server.exe"
        elif client == "codex":
            path = self.root / f"WindowsApps/OpenAI.Codex_{version}_x64__2p2nqsd0c76g0/app/ChatGPT.exe"
            helper = path.parent / "resources/codex.exe"
        else:
            path = self.root / f"WindowsApps/Claude_{version}_x64__pzs8sxrjxfjjc/app/Claude.exe"
            helper = path.parent / "resources/claude-ssh-proxy.exe"
        helper.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.touch()
            (path.parent / "resources/app.asar").touch()
        helper.write_bytes(b"version" * version)
        self.paths[client] = path
        return path

    def arm(self, client):
        path = self.install(client, 1)
        port = CLIENT_PORTS[client]
        core = self.routes.cores[client] = Mock(port=port)
        core.process.poll.return_value = None
        core.process.pid = port + 1000
        core.selected.return_value = ("first", "one")
        core._owns_listener.return_value = True
        self.routes.prefs[client] = self.routes.reference(("first", "one"))
        self.guard.configure(client, True, True, True, core.process)
        original = Mock(pid=10, _handle=20)
        original.poll.return_value = 0
        self.api.image.return_value = path
        self.worker.track(client, original, path)
        self.active[client] = path, port, core.process.pid
        return self.guard.locks[client]

    def update(self, client, *, proxied=False):
        path = self.install(client, 2)
        self.active[client] = (path, *self.active[client][1:])
        self.api.replacement.return_value = _Replacement(123, 101 * _SECOND, 7, proxied, image=path)
        return path

    def poll(self):
        self.worker.poll(self.active, self.gate.prepare, self.launch, self.notice)
        self.now.return_value += 3 * _SECOND

    def check_guard(self, seconds):
        self.clock.return_value = seconds
        self.guard.poll(self.routes.cores, self.notice, refresh=self.gate.refresh, failed=self.warn)

    def test_original_port_and_selection_for_all_clients(self):
        for client in CLIENT_PORTS:
            with self.subTest(client=client):
                self.api.gone.return_value = False
                self.api.request_close.reset_mock()
                self.launch.reset_mock()
                self.create.reset_mock()
                lock = self.arm(client)
                before = _fingerprint(lock.paths[0])
                new = self.update(client)
                self.assertNotEqual(before, _fingerprint(new))
                self.poll()
                self.assertIsNone(lock.bound)
                self.poll()
                self.api.request_close.assert_called_once()
                self.assertIsNone(lock.bound)
                self.assertIn(("refresh", None), lock.events)
                self.assertEqual(lock.paths, guard_targets(client, new))
                self.api.gone.return_value = True
                self.poll()
                self.launch.assert_called_once_with(client)
                self.assertIs(lock.bound, self.routes.cores[client].process)
                self.assertEqual(self.routes.choice(client), ("first", "one"))
                self.assertNotIn(client, self.gate.pins)
                self.create.assert_called_once()  # no second UAC
        self.clear.assert_not_called()
        self.warn.assert_not_called()

    def test_locked_tray_waits_hours_and_launches_once_on_original_node(self):
        lock = self.arm("codex")
        self.update("codex")
        self.poll()
        self.poll()
        for _ in range(3):
            self.now.return_value += 7200 * _SECOND
            self.poll()
            self.assertIsNone(lock.bound)
            self.assertIn("codex", self.gate.pins)
        self.api.request_close.assert_called_once()
        self.launch.assert_not_called()
        self.api.gone.return_value = True
        self.poll()
        self.poll()
        self.launch.assert_called_once_with("codex")
        self.assertIs(lock.bound, self.routes.cores["codex"].process)
        self.warn.assert_not_called()

    def test_deliberate_manual_launch_after_ordinary_exit_does_not_wait_two_minutes(self):
        lock = self.arm("codex")
        self.api.replacement.return_value = None
        self.poll()
        self.assertIn("codex", self.gate.pins)
        self.running.return_value = True
        with self.assertRaises(ValueError):
            self.worker.manual_launch("codex", self.paths["codex"])
        self.assertIsNone(lock.bound)
        self.running.return_value = False
        self.worker.manual_launch("codex", self.paths["codex"])
        self.assertFalse(self.gate.pins)
        self.assertFalse(self.worker._tracked)

    def test_long_wait_never_grants_a_lingering_process_or_second_launch(self):
        lock = self.arm("codex")
        self.update("codex")
        self.poll()
        self.poll()
        self.api.gone.return_value = True
        self.running.return_value = True
        self.now.return_value += 400 * _SECOND
        self.poll()
        with self.assertRaises(ValueError):
            self.worker.manual_launch("codex", self.paths["codex"])
        self.assertIsNone(lock.bound)
        self.launch.assert_not_called()
        self.running.return_value = False
        self.now.return_value += 15 * _SECOND
        self.poll()
        self.launch.assert_called_once()

    def test_long_wait_cancelled_when_route_disabled(self):
        lock = self.arm("claude")
        self.update("claude")
        self.poll()
        self.poll()
        self.now.return_value += 300 * _SECOND
        self.poll()
        self.active.clear()
        self.api.gone.return_value = True
        self.poll()
        self.assertFalse(self.gate.pins)
        self.assertIsNone(lock.bound)
        self.launch.assert_not_called()

    def test_busy_background_does_not_reopen_port_on_each_poll(self):
        lock = self.arm("antigravity")
        self.update("antigravity")
        self.poll()
        self.poll()
        self.api.gone.return_value = True
        self.launch.side_effect = [ClientStillRunning(), True]
        self.poll()
        count = len(lock.events)
        with patch("antigravity_reconnect.app_running", side_effect=[True, False]):
            self.now.return_value += 180 * _SECOND
            self.poll()
            self.assertEqual(count, len(lock.events))
            self.assertIsNone(lock.bound)
            self.now.return_value += 13 * _SECOND
            self.poll()
        self.assertEqual(self.launch.call_count, 2)
        self.warn.assert_not_called()

    def test_registered_version_changes_while_old_install_still_exists(self):
        lock = self.arm("claude")
        old = lock.paths[0]
        path = self.update("claude")
        self.assertTrue(old.is_file())
        self.check_guard(3)
        self.assertEqual(lock.paths[0], path)
        self.assertIs(lock.bound, self.routes.cores["claude"].process)
        self.create.assert_called_once()
        self.warn.assert_not_called()

    def test_new_worker_refresh_does_not_open_a_suspended_port(self):
        lock = self.arm("codex")
        self.update("codex")
        self.poll()
        cached = self.root / "OpenAI/Codex/bin/abcde12345678901/codex.exe"
        cached.parent.mkdir(parents=True)
        cached.touch()
        self.check_guard(3)
        self.assertIn(cached, lock.paths)
        self.assertIsNone(lock.bound)
        self.create.assert_called_once()

    def test_proxied_replacement_is_adopted_only_after_refresh(self):
        lock = self.arm("codex")
        new = self.update("codex", proxied=True)
        replacement = _Launch(Mock(), new, _fingerprint(new))
        self.api.adopt.return_value = replacement
        self.poll()
        self.assertIs(self.worker._tracked["codex"], replacement)
        self.assertEqual(lock.paths[0], new)
        self.assertEqual(lock.events[-3:], [("bind", None), ("refresh", None),
                                           ("bind", self.routes.cores["codex"].process)])
        self.api.request_close.assert_not_called()
        self.launch.assert_not_called()
        self.warn.assert_not_called()

    def test_same_node_label_from_another_subscription_cannot_be_adopted(self):
        lock = self.arm("claude")
        self.update("claude")
        self.poll()
        self.routes.prefs["claude"] = self.routes.reference(("other", "one"))
        self.routes.cores["claude"].selected.return_value = ("other", "one")
        self.poll()
        self.assertIsNone(lock.bound)
        self.warn.assert_called_once()
        self.assertIn("订阅", self.warn.call_args.args[1])
        self.api.request_close.assert_not_called()
        self.launch.assert_not_called()

    def test_listener_owner_swapped_before_launch(self):
        lock = self.arm("antigravity")
        self.update("antigravity")
        self.poll()
        self.poll()
        self.api.gone.return_value = True
        self.routes.cores["antigravity"]._owns_listener.return_value = False
        self.poll()
        self.launch.assert_not_called()
        self.assertIsNone(lock.bound)
        self.warn.assert_called_once()
        self.assertIn("端口", self.warn.call_args.args[1])

    def test_reject_unverified_image_before_adoption(self):
        lock = self.arm("codex")
        self.update("codex", proxied=True)
        self.api.replacement.return_value = _Replacement(123, 101 * _SECOND, 7, True, image=self.root/"codex.exe")
        self.poll()
        self.api.adopt.assert_not_called()
        self.assertIsNone(lock.bound)
        self.warn.assert_called_once()

    def test_helper_busy_and_user_command_keep_port_closed(self):
        lock = self.arm("antigravity")
        self.update("antigravity")
        self.poll()
        self.poll()
        self.api.gone.return_value = True
        self.launch.side_effect = ClientStillRunning("busy")
        self.poll()
        self.assertIsNone(lock.bound)
        self.commands.put(("disable", "antigravity"))
        self.poll()
        self.assertIsNone(lock.bound)
        self.launch.assert_called_once()
        self.warn.assert_not_called()

    def test_partial_install_retries_without_elevation_then_timeout_stays_blocked(self):
        lock = self.arm("antigravity")
        server = lock.paths[1]
        server.unlink()
        self.check_guard(3)
        self.assertIsNone(lock.bound)
        self.warn.assert_not_called()
        server.touch()
        self.check_guard(6)
        self.assertIs(lock.bound, self.routes.cores["antigravity"].process)
        server.unlink()
        self.check_guard(9)
        self.check_guard(130)
        self.warn.assert_called_once()
        self.assertFalse(lock.alive)
        self.assertTrue(self.guard.options("antigravity")["locked"])
        self.clear.assert_not_called()
        self.create.assert_called_once()

    def test_renewal_failure_and_dead_helper_never_clear_or_elevate(self):
        first = self.arm("claude")
        other = self.arm("codex")
        self.update("claude")
        first.refresh = Mock(side_effect=OSError("secret"))
        self.check_guard(3)
        self.assertFalse(first.alive)
        self.assertTrue(other.alive)
        self.assertIs(other.bound, self.routes.cores["codex"].process)
        self.assertNotIn("secret", str(self.warn.call_args))
        other.alive = False
        self.check_guard(6)
        self.assertEqual(self.warn.call_count, 2)
        self.assertEqual(self.create.call_count, 2)
        self.clear.assert_not_called()

    def test_explicit_store_exe_follows_only_registered_install(self):
        old = self.install("claude", 1)
        new = self.install("claude", 2)
        self.assertTrue(same_install("claude", old, new))
        self.addCleanup(_updated_entry.cache_clear)
        registrations = frozenset([new.parent.parent.name.casefold()])
        with patch("antigravity_guard_targets._registered_packages", return_value=registrations):
            self.assertEqual(current_entry("claude", old), new)
            self.assertEqual(current_entry("claude", old), new)
            other = self.root / "other" / old.relative_to(self.root)
            with self.assertRaises(ValueError):
                current_entry("claude", other)
            other = Path(str(old).replace("pzs8sxrjxfjjc", "other"))
            with self.assertRaises(ValueError):
                current_entry("claude", other)

    def test_switch_of_store_alias_stays_inside_the_package_family(self):
        folder = self.root / "Microsoft/WindowsApps/OpenAI.Codex_2p2nqsd0c76g0"
        old = folder / "codex-desktop.exe"
        new = folder / "chatgpt-desktop.exe"
        self.assertTrue(same_install("codex", old, new))
        self.assertFalse(same_install("codex", old, self.root / new.name))

    def test_worker_failure_closes_only_failed_client_and_keeps_saved_node(self):
        store = SubscriptionStore(data_dir=self.root, verge_dir=self.root / "verge")
        events = Queue()
        for client in CLIENT_PORTS:
            self.arm(client)
            self.routes.cores[client].connection_snapshot.return_value = {}
        self.routes.load = Mock()
        self.routes.close = Mock()  # inspect the state just before normal shutdown
        self.routes.disable = Mock(side_effect=self.routes.cores.pop)
        self.routes.app_path = self.paths.get
        failed = self.guard.locks["claude"]
        self.update("claude")
        failed.refresh = Mock(side_effect=OSError("private detail"))
        self.clock.return_value = 3
        self.commands.put(("close", None))
        with patch("antigravity_subscriptions.SubscriptionStore", return_value=store), \
                patch("antigravity_node_picker.ClientRoutes", return_value=self.routes), \
                patch("antigravity_node_picker.ClientProtection", return_value=self.guard), \
                patch("antigravity_node_picker.ConnectionWatch"), \
                patch("antigravity_node_picker.TrafficMonitor"), \
                patch("antigravity_node_picker.warm_guard_checks"), \
                patch("antigravity_node_picker.read_choice", return_value=None):
            serve(self.commands, events)
        self.assertFalse([e for e in events.queue if e[0] in ("failed", "fatal")], list(events.queue))
        self.routes.disable.assert_called_once_with("claude")
        self.assertEqual(set(self.routes.cores), {"codex", "antigravity"})
        self.assertEqual(self.routes.choice("claude"), ("first", "one"))
        self.assertFalse(failed.alive)
        self.clear.assert_not_called()
        alerts = [e[1] for e in events.queue if e[0] == "reconnect_warning"]
        self.assertEqual(len(alerts), 1)
        self.assertIn("停止", alerts[0])
        self.assertNotIn("private detail", alerts[0])
