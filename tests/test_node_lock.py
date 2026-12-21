"""Portable lock settings, controller handoff and integration. No policy writes or UAC."""

import ctypes
import mmap
import os
from pathlib import Path
from queue import Queue
import struct
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from antigravity_firewall import GuardError, NodeLock
from antigravity_guard import ClientProtection
from antigravity_node_picker import serve
from antigravity_subscriptions import SubscriptionStore


APP = "antigravity"
IMAGE = Path(r"C:\Apps\Antigravity\Antigravity.exe")


class NodeLockTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.guard = ClientProtection(self.root, Mock())
        self.addCleanup(self.guard.close)
        for name, value in [("guard_targets", (IMAGE,)), ("configured_app_path", IMAGE),
                            ("clear_guard", None), ("guard_matches", True)]:
            p = patch("antigravity_guard." + name, return_value=value)
            setattr(self, name, p.start())
            self.addCleanup(p.stop)

    @patch("antigravity_guard.NodeLock")
    def test_legacy_marker_upgrade_per_client_and_downgrade(self, factory):
        factory.return_value.paths = (IMAGE,)
        guard = self.guard
        guard.directory.mkdir()
        guard.marker(APP).write_bytes(b"1\n")
        self.assertEqual(guard.options(APP), dict(guard=True, locked=False, reconnect=False))
        guard.ensure(APP)
        factory.assert_not_called()
        proc = Mock()
        guard.configure(APP, True, True, True, proc)
        guard.ensure(APP, proc)
        factory.assert_called_once_with(APP, (IMAGE,))
        factory.return_value.bind.assert_called_with(proc)
        restored = ClientProtection(self.root, Mock())
        self.assertEqual(restored.auto, {APP})
        self.assertTrue(restored.states()[APP]["locked"])
        self.assertFalse(restored.requested("claude"))
        guard.configure(APP, True, False, True, proc)
        factory.return_value.close.assert_called_once()
        self.assertFalse(guard.options(APP)["locked"])
        guard.configure(APP, False, False, True)
        self.assertEqual(guard.auto, {APP})
        self.assertFalse(guard.requested(APP))
        guard.configure(APP, False, False, False)
        self.assertFalse(guard.marker(APP).exists())
        self.assertNotIn(APP, guard.auto)

    @patch("antigravity_guard.NodeLock")
    def test_cancel_and_failed_downgrade_do_not_silently_weaken_lock(self, factory):
        guard = self.guard
        factory.return_value.bind.side_effect = GuardError("cancelled", 22)
        with self.assertRaises(GuardError):
            guard.configure(APP, True, True, True)
        self.assertEqual(guard.options(APP), dict(guard=True, locked=True, reconnect=False))
        self.assertNotIn(APP, guard.locks)
        self.guard_matches.side_effect = OSError("unavailable")
        with self.assertRaises(OSError):
            guard.configure(APP, True, False, True)
        self.assertTrue(guard.requested(APP))
        self.assertTrue(guard.options(APP)["locked"])
        with self.assertRaises(GuardError):
            guard.ensure(APP)
        self.assertIn("未确认", guard.states()[APP]["status"])

    def test_corrupt_config_prevents_unprotected_launch_and_can_be_cleared(self):
        guard = self.guard
        guard.directory.mkdir()
        guard.marker(APP).write_bytes(b'{"locked":true}')
        with self.assertRaises(ValueError):
            guard.ensure(APP)
        self.assertIn("异常", guard.states()[APP]["status"])
        guard.disable(APP)
        self.assertFalse(guard.requested(APP))

    @patch("antigravity_guard.NodeLock")
    def test_paths_changed_or_helper_lost(self, factory):
        first, second = Mock(), Mock()
        factory.side_effect = [first, second]
        guard = self.guard
        guard.configure(APP, True, True, True)
        self.guard_targets.return_value = (IMAGE, Path("new-helper.exe"))
        guard.ensure(APP)
        first.close.assert_called_once()
        second.healthy.return_value = False
        notify = Mock()
        guard.poll({APP: Mock()}, notify)
        self.assertNotIn(APP, guard.locks)
        self.assertTrue(guard.options(APP)["locked"])
        second.close.assert_called_once()
        notify.assert_called_once()

    @unittest.skipUnless(os.name == "nt", "requires Windows named maps")
    def test_controller_acknowledges_exact_process_identity_and_stop(self):
        seen = []
        updates = []

        def helper(op, client, paths, *, elevate, channel):
            self.assertEqual((op, client, paths, elevate), ("lock", APP, (IMAGE,), True))
            with mmap.mmap(-1, 32 + NodeLock._PATH_BYTES, tagname="Local\\AntiWall-" + channel) as shared:
                deadline = time.monotonic() + 6
                while time.monotonic() < deadline:
                    request, ack, pid, born = struct.unpack_from("<iii4xq", shared)
                    if request == -1:
                        return 0
                    if request and request != ack:
                        seen.append((pid, born))
                        size = struct.unpack_from("<I", shared, 28)[0]
                        updates.append(shared[32:32 + size].decode("utf-8").splitlines())
                        struct.pack_into("<i", shared, 24, ctypes.windll.kernel32.GetTickCount())
                        struct.pack_into("<i", shared, 4, request)
                    time.sleep(.005)
            return 4

        with patch("antigravity_firewall._run", side_effect=helper) as run, \
                patch("antigravity_firewall._user_sid", return_value="S-1-5-21-123-456-789-1001"):
            lock = NodeLock(APP, [IMAGE])
            process = Mock(pid=os.getpid(), _handle=-1)
            process.poll.return_value = None
            try:
                lock.bind(None)
                lock.bind(process)
                self.assertTrue(lock.healthy())
                lock.bind(None)
                new = (IMAGE, IMAGE.parent / "resources/bin/language_server.exe")
                lock.refresh(new, None)
                self.assertEqual(lock.paths, new)
                self.assertIsNone(lock.bound)
                lock.bind(process)
            finally:
                lock.close()
            self.assertFalse(lock.worker.is_alive())
            self.assertIsNone(lock.error)
            run.assert_called_once()
            endpoint = process.pid, lock.api.born(-1)
            self.assertEqual(seen, [(0, 0), endpoint, (0, 0), (0, 0), endpoint])
            self.assertEqual(updates, [[], [], [], list(map(str, new)), []])

    @patch("antigravity_node_picker.AutoReconnect")
    @patch("antigravity_node_picker.ConnectionWatch")
    @patch("antigravity_guard.NodeLock")
    def test_picker_arms_only_after_lock_and_refuses_changed_node(self, factory, watch, auto):
        factory.return_value.paths = (IMAGE,)
        factory.return_value.bound = None
        store = SubscriptionStore(data_dir=self.root, verge_dir=self.root / "verge")
        routes = Mock(entries=[], catalog={}, cores={}, ports={APP: 17897})
        routes.apps = {APP: {"name": "Antigravity"}}
        choice = ("subscription", "chosen")
        routes.choice.return_value = choice
        routes.app_path.return_value = IMAGE
        core = Mock(port=17897, app=None)
        core.process.pid = 800
        core.process.poll.return_value = None
        core.selected.return_value = choice
        core._owns_listener.return_value = True
        core.connection_snapshot.return_value = []
        routes.select.side_effect = lambda *a, **kw: routes.cores.update({APP: core})
        process = Mock(pid=801)
        process.poll.return_value = None
        routes.launch.side_effect = lambda client: setattr(core, "app", process)
        watch.return_value.connected = set()
        watch.return_value.alerts.return_value = {}
        verified = []

        def poll(active, prepare, launch, notify):
            if not core.app:
                return
            self.assertEqual(active[APP], (IMAGE, 17897, 800))
            self.assertTrue(prepare(APP))
            core.selected.return_value = ("subscription", "wrong")
            with self.assertRaises(RuntimeError):
                prepare(APP)
            verified.append(True)
            core.selected.return_value = choice
            commands.put(("close", None))
            self.assertFalse(prepare(APP))

        auto.return_value.poll.side_effect = poll
        commands, events = Queue(), Queue()
        commands.put(("protection_set", (APP, True, True, True)))
        commands.put(("enable", (APP, choice)))
        commands.put(("launch", APP))
        with patch("antigravity_subscriptions.SubscriptionStore", return_value=store), \
                patch("antigravity_node_picker.ClientRoutes", return_value=routes), \
                patch("antigravity_node_picker.read_choice", return_value=None), \
                patch.object(commands, "get", wraps=commands.get) as get:
            # A failed command should fail this test rather than poll indefinitely.
            get.side_effect = lambda **kwargs: Queue.get(commands, **kwargs) if not commands.empty() else ("close", None)
            serve(commands, events)
        self.assertFalse([e for e in events.queue if e[0] in ("failed", "fatal")], list(events.queue))
        self.assertEqual(verified, [True])
        auto.return_value.track.assert_called_once_with(APP, process, IMAGE)
        factory.return_value.bind.assert_called_with(core.process)
        factory.return_value.close.assert_called_once()
