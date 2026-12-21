"""Per-client preferences and session lifecycle. Never install a native filter."""
import os
from pathlib import Path
from queue import Queue
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import antigravity_clients as clients
import antigravity_firewall as firewall
import antigravity_network_protection as scope


class NetworkProtectionTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.main = self.root / "codex.exe"
        self.main.touch()
        self.paths = self.enterContext(patch.object(scope, "guard_targets", return_value=(self.main,)))
        self.enterContext(patch.object(scope, "configured_app_path", return_value=self.main))
        self.enterContext(patch.object(scope, "installed_helpers", return_value=()))
        self.factory = self.enterContext(patch.object(scope, "NetworkShield", side_effect=self.make))
        self.service = scope.NetworkProtection(self.root, Mock())
        self.addCleanup(self.service.close)

    def make(self, client, paths):
        helper = Mock(paths=paths)
        helper.healthy.return_value = True
        helper.refresh.side_effect = lambda p, _: setattr(helper, "paths", p)
        return helper

    def test_opt_in_only_persists_intent_and_never_touches_original_guard(self):
        old = self.root / "protection/codex.enabled"
        old.parent.mkdir()
        old.write_bytes(b"existing")
        self.assertFalse(self.service.enabled)
        self.assertFalse(self.service.ensure("custom", interactive=True))
        with self.assertRaises(ValueError):
            self.service.configure("other", True, True)
        self.service.configure("codex", True, False)
        self.assertEqual(self.service.states()["codex"], dict(enabled=True, active=False, error=""))
        self.assertEqual(scope.NetworkProtection(self.root, Mock()).enabled, {"codex"})
        with self.assertRaises(RuntimeError):
            self.service.ensure("codex", interactive=False)
        self.factory.assert_not_called()
        self.assertTrue(self.service.ensure("codex", interactive=True))
        session = self.service.sessions["codex"]
        self.assertTrue(self.service.states()["codex"]["active"])
        session.bind.assert_called_once_with(None)
        self.service.poll({}, Mock())
        session.close.assert_called_once()
        self.assertFalse(self.service.states()["codex"]["active"])
        self.assertTrue(self.service.states()["codex"]["enabled"])
        self.service.configure("codex", False, False)
        self.assertFalse(scope.NetworkProtection(self.root, Mock()).enabled)
        self.assertEqual(list(old.parent.iterdir()), [old])
        self.assertEqual(old.read_bytes(), b"existing")

    def test_separate_sessions_terminate_independently(self):
        for key in clients.CLIENT_NAMES:
            self.service.configure(key, True, True)
        sessions = dict(self.service.sessions)
        self.service.configure("claude", False, True)
        self.service.poll({"codex": object(), "antigravity": object()}, Mock())
        sessions["claude"].close.assert_called_once()
        self.assertEqual(self.service.enabled, {"codex", "antigravity"})
        self.assertEqual(self.service.sessions["codex"], sessions["codex"])
        sessions["antigravity"].close.assert_not_called()
        self.service.close()
        for helper in sessions.values():
            helper.close.assert_called_once()

    def test_no_background_elevation_after_losing_heartbeat(self):
        self.service.configure("codex", True, True)
        session = self.service.sessions["codex"]
        session.healthy.return_value = False
        notify = Mock()
        for _ in range(3):
            self.service.poll({"codex": object()}, notify)
        notify.assert_called_once()
        self.assertFalse(self.service.states()["codex"]["active"])
        with self.assertRaises(RuntimeError):
            self.service.ensure("codex", interactive=False)
        self.factory.assert_called_once()
        self.assertTrue(self.service.ensure("codex", interactive=True))
        self.assertEqual(self.factory.call_count, 2)
        session.close.assert_called_once()
        self.assertTrue(self.service.states()["codex"]["active"])

    def test_new_approved_paths_reuse_session_and_unknown_installs_are_rejected(self):
        self.service.configure("codex", True, True)
        session = self.service.sessions["codex"]
        extra = self.root / "helper.exe"
        extra.touch()
        self.paths.return_value = (self.main, extra)
        with patch.object(scope, "installed_helpers", return_value=[extra]):
            self.service.next_check["codex"] = 0
            self.service.poll({"codex": object()}, Mock())
        session.refresh.assert_called_once_with((self.main, extra), None)
        self.paths.return_value = (self.root / "untrusted" / "codex.exe",)
        with self.assertRaises(RuntimeError):
            self.service.ensure("codex", interactive=False)
        self.factory.assert_called_once()
        self.assertFalse(self.service.states()["codex"]["active"])

    def test_uac_or_atomic_save_failure_leaves_no_silent_new_preference(self):
        bad = self.make("codex", ())
        bad.bind.side_effect = firewall.GuardError("cancelled", 22)
        self.factory.side_effect = [bad]
        with self.assertRaises(firewall.GuardError):
            self.service.configure("codex", True, True)
        bad.close.assert_called_once()
        good = self.make("codex", (self.main,))
        self.factory.side_effect = [good]
        with patch.object(scope, "atomic_write", side_effect=PermissionError()):
            with self.assertRaises(PermissionError):
                self.service.configure("codex", True, True)
        good.close.assert_called_once()
        self.assertFalse(self.service.sessions)
        self.assertFalse(self.service.enabled)

    def test_flags_go_only_to_new_builtin_client_not_os_or_custom_apps(self):
        previous = os.environ.copy()
        with patch.dict(clients._launched, {}, clear=True), \
             patch.object(clients, "_desktop_running", return_value=False), \
             patch.object(clients.subprocess, "Popen") as start:
            start.return_value.wait.side_effect = subprocess.TimeoutExpired("mock", 1)
            start.return_value.poll.return_value = None
            for app in [*clients.CLIENT_NAMES, "custom"]:
                clients.launch_client(app, self.main, 17900, protect_network=True)
                args = start.call_args.args[0]
                self.assertIn("--proxy-server=http://127.0.0.1:17900", args)
                if app == "custom":
                    self.assertEqual(len(args), 2)
                    continue
                self.assertIn("--disable-quic", args)
                self.assertIn("--force-webrtc-ip-handling-policy=disable_non_proxied_udp", args)
                opt = next(value for value in args if value.startswith("--host-resolver-rules="))
                self.assertNotIn("MAP * ", opt)
                self.assertNotIn(".local ", opt)
                self.assertNotIn("*.googleapis.com ", opt)
                self.assertIn(clients._SERVICE_NAMES[app][0], opt)
                with self.assertRaises(RuntimeError):
                    clients.launch_client(app, self.main, 17900)
            clients._launched.clear()
            clients.launch_client("claude", self.main, 17898)
            self.assertEqual(len(start.call_args.args[0]), 2)
        self.assertEqual(os.environ.copy(), previous)

    def test_native_operation_requires_known_client_validated_channel_and_elevation(self):
        image = Path(r"C:\Apps\Claude\Claude.exe")
        channel = "100-1000-" + "a" * 32
        with patch.object(firewall, "_user_sid", return_value="S-1-5-21-1000"), \
             patch.object(firewall, "_helper", return_value=(image, "a"*64)), \
             patch.object(firewall, "_encoded_request", return_value="probe") as encode, \
             patch.object(firewall.subprocess, "run", return_value=Mock(returncode=0)) as invoke:
            for key, auth, token in [("claude", False, channel), ("other", True, channel), ("claude", True, "!")]:
                with self.assertRaises(ValueError):
                    firewall._run("network", key, (image,), elevate=auth, channel=token)
            invoke.assert_not_called()
            self.assertEqual(firewall._run("network", "claude", (image,), elevate=True, channel=channel), 0)
            self.assertEqual(encode.call_args.args[2], ["network", "claude", "S-1-5-21-1000", channel, str(image)])
            self.assertEqual(firewall.NetworkShield.operation, "network")
            self.assertEqual(firewall.NodeLock.operation, "lock")

    def test_controller_pins_protection_before_start_and_only_adds_flags_to_opted_in_app(self):
        from antigravity_node_picker import serve
        from antigravity_routes import CLIENT_PORTS
        from antigravity_subscriptions import SubscriptionStore

        store = SubscriptionStore(data_dir=self.root, verge_dir=self.root / "verge")
        routes = Mock(entries=[], catalog={}, cores={}, ports=CLIENT_PORTS)
        routes.apps = {k: {"name": name} for k, name in clients.CLIENT_NAMES.items()}
        routes.choice.return_value = ("demo", "demo")
        routes.app_path.return_value = self.main
        routes.states.side_effect = lambda: {k: dict(enabled=k in routes.cores, port=p, choice=("demo", "demo"))
                                             for k, p in CLIENT_PORTS.items()}
        actions = []

        def enable(key, choice, *, enable):
            actions.append(("enable", key))
            core = routes.cores[key] = Mock(port=CLIENT_PORTS[key], app=None)
            core.process.pid = CLIENT_PORTS[key]
            core.process.poll.return_value = None
            core.connection_snapshot.return_value = []

        def launch(key, *, protect_network=False):
            actions.append(("launch", key, protect_network))
            routes.cores[key].app = Mock(pid=123)

        def helper(key, paths):
            actions.append(("authorize", key))
            return self.make(key, paths)

        self.factory.side_effect = helper
        routes.select.side_effect = enable
        routes.launch.side_effect = launch
        commands, events = Queue(), Queue()
        commands.put(("network_view", True))
        commands.put(("network_save", ("codex", True)))
        for client in ("codex", "claude"):
            commands.put(("enable", (client, ("demo", "demo"))))
            commands.put(("launch", client))
        commands.put(("network_view", False))
        commands.put(("close", None))
        with patch("antigravity_subscriptions.SubscriptionStore", return_value=store), \
                patch("antigravity_node_picker.ClientRoutes", return_value=routes), \
                patch("antigravity_node_picker.ConnectionWatch"), \
                patch("antigravity_node_picker.ClientProtection") as guard, \
                patch("antigravity_node_picker.SystemProxy") as system, \
                patch("antigravity_node_picker.read_choice", return_value=None):
            guard.return_value.requested.return_value = False
            guard.return_value.auto = guard.return_value.locks = set()
            system.return_value.core = system.return_value.tun = None
            system.return_value.error = ""
            serve(commands, events)
        self.assertFalse([e for e in events.queue if e[0] in ("failed", "fatal")], list(events.queue))
        self.assertTrue(any(e[0] == "network_state" and e[1]["codex"]["active"] for e in events.queue))
        self.assertEqual(actions, [("authorize", "codex"), ("enable", "codex"), ("launch", "codex", True),
                                   ("enable", "claude"), ("launch", "claude", False)])
