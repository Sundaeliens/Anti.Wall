"""Windows TUN control channel. Real loopback sockets, no UAC or adapter changes."""

from contextlib import contextmanager
import ctypes
import hashlib
import os
from pathlib import Path
from queue import Queue
import socket
import struct
import sys
import tempfile
from threading import Thread
import unittest
from unittest.mock import Mock, patch

if os.name == "nt":
    import antigravity_tun_session as session


@contextmanager
def _pair():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.settimeout(3)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        with socket.create_connection(server.getsockname(), timeout=3) as helper:
            gui, _addr = server.accept()
            with gui:
                gui.settimeout(3)
                yield gui, helper


@unittest.skipUnless(os.name == "nt", "Windows TUN worker handshake")
class TunHandshakeTests(unittest.TestCase):
    ticket = "a" * 64

    def test_long_and_short_windows_executable_paths(self):
        original = Path(sys.executable)
        if len(original.drive) == 2:
            self.assertTrue(session._same_program(Path("\\\\?\\" + str(original)), original))
        buf = ctypes.create_unicode_buffer(32768)
        if ctypes.windll.kernel32.GetShortPathNameW(str(original), buf, len(buf)):
            self.assertTrue(session._same_program(Path(buf.value), original))
        with tempfile.TemporaryDirectory() as folder:
            other = Path(folder) / original.name
            other.touch()
            self.assertFalse(session._same_program(other, original))

    def test_success_requires_exact_session_program_socket_and_ticket(self):
        with _pair() as (gui, helper), patch.object(ctypes.windll.shell32, "IsUserAnAdmin", return_value=1):
            self.assertEqual(session._worker_handshake(helper, os.getpid(), self.ticket), 0)
            session._read_handshake(gui, self.ticket)

    def test_helper_only_sends_fixed_codes_on_rejection(self):
        for admin, failure, code, status in [
                (0, None, "ADMIN", 3),
                (1, session.TunHandshakeError("IMAGE-QUERY", 5), "IMAGE-QUERY", 5),
                (1, OSError("subscription secret"), "VERIFY", 5)]:
            with self.subTest(code=code), _pair() as (gui, helper), \
                    patch.object(ctypes.windll.shell32, "IsUserAnAdmin", return_value=admin), \
                    patch.object(session, "_verify_parent", side_effect=failure) as verify:
                self.assertEqual(session._worker_handshake(helper, os.getpid(), self.ticket), status)
                if not admin:
                    verify.assert_not_called()
                self.assertEqual(session._receive(gui),
                                 {"handshake_error": code, "winerror": 5 if code == "IMAGE-QUERY" else None})

    def test_malformed_or_unauthenticated_frames_never_authorize_or_echo_data(self):
        for payload, code in [
                ({"handshake_error": "PEER", "winerror": "sensitive"}, "PEER"),
                ({"handshake_error": "sensitive", "winerror": 5}, "REPLY"),
                ({"handshake_error": "PEER", "winerror": 0, "ticket": self.ticket}, "REPLY"),
                ({"ticket": "sensitive"}, "TICKET"), ({"ticket": []}, "REPLY"),
                ({"ticket": "秘密"}, "REPLY"), ([], "REPLY"), ("x" * 600, "REPLY"), (None, "EOF")]:
            with self.subTest(code=code), _pair() as (gui, helper):
                if payload is None:
                    helper.shutdown(socket.SHUT_WR)
                else:
                    session._send(helper, payload)
                with self.assertRaises(session.TunHandshakeError) as result:
                    session._read_handshake(gui, self.ticket)
                self.assertEqual(result.exception.code, code)
                self.assertNotIn("sensitive", str(result.exception))
                self.assertNotIn(self.ticket, str(result.exception))

    def test_session_mismatch_and_query_error_stop_before_pairing(self):
        with _pair() as (_, helper), patch.object(session, "_WindowsTables") as factory:
            api = factory.return_value
            api.session = 1
            api.session_of.return_value = 2
            with self.assertRaisesRegex(session.TunHandshakeError, "TUN-SESSION]"):
                session._verify_parent(helper, os.getpid())
            api.open_process.assert_not_called()
            api.session_of.return_value = 1
            api.image_path.side_effect = ctypes.WinError(5)
            with self.assertRaisesRegex(session.TunHandshakeError, "TUN-IMAGE-QUERY.*WinError 5"):
                session._verify_parent(helper, os.getpid())
            api.close.assert_called_once_with(api.open_process.return_value)
            api.connections.assert_not_called()

    def test_pending_tcp_pair_retries_but_never_accepts_unmatched_peers(self):
        with _pair() as (_, helper), patch.object(session.time, "sleep"):
            api = Mock()
            # Return empty samples twice, then delegate to the actual IPv4 table.
            def read(*args, **kwargs):
                if api.connections.call_count == 3:
                    session._WindowsTables().connections(*args, **kwargs)
            api.connections.side_effect = read
            session._verify_peer(api, helper, os.getpid())
            self.assertEqual(api.connections.call_count, 3)
            with self.assertRaisesRegex(session.TunHandshakeError, "TUN-PEER"):
                session._verify_peer(api, helper, os.getpid())
            api.connections.side_effect = ctypes.WinError(50)
            with self.assertRaisesRegex(session.TunHandshakeError, "TUN-TCP-TABLE.*WinError 50"):
                session._verify_peer(api, helper, os.getpid())

    def test_picker_and_log_report_same_worker_error_without_secrets(self):
        from antigravity_brand import APP_TITLE
        from antigravity_node_picker import serve
        from antigravity_subscriptions import SubscriptionStore

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            store = SubscriptionStore(data_dir=root, verge_dir=root / "no-verge")
            commands, events = Queue(), Queue()
            commands.put(("tun_enable", None))
            commands.put(("tun_enable", None))
            commands.put(("close", None))
            with patch("antigravity_subscriptions.SubscriptionStore", return_value=store), \
                    patch("antigravity_node_picker.read_choice", return_value=None), \
                    patch("antigravity_routes.configured_app_path", return_value=None), \
                    patch("antigravity_system.SystemProxy.enable_tun",
                          side_effect=[session.TunHandshakeError("TCP-TABLE", 50), ValueError("sensitive")]):
                serve(commands, events)
            log = (root / "logs" / "antiwall.log").read_text("utf-8")
            failures = [event for event in events.queue if event[0] == "failed"]
            self.assertEqual(len(failures), 2)
            self.assertIn("TUN-TCP-TABLE", failures[0][-1])
            self.assertIn("WinError 50", failures[0][-1])
            self.assertIn(failures[0][-1], log)
            self.assertIn(APP_TITLE, log)
            self.assertNotIn("sensitive", log)


@unittest.skipUnless(os.name == "nt", "Windows TUN control channel")
class TunSessionTests(unittest.TestCase):
    def _patch(self, attr, **kwargs):
        item = patch.object(session, attr, **kwargs)
        self.addCleanup(item.stop)
        return item.start()

    def setUp(self):
        self._patch("_start_worker", side_effect=AssertionError("unexpected UAC"))
        self._patch("pinned_engine", side_effect=AssertionError("unexpected engine access"))
        self._patch("check_conflicts")
        self.ready = self._patch("tun_ready", return_value=True)
        self.factory = self._patch("TunCore")
        self.core = self.factory.return_value
        self.core.__enter__.return_value = self.core
        self.core.mounted = False
        self.core.mount.side_effect = lambda: setattr(self.core, "mounted", True)
        self.core.process.poll.return_value = None
        self.core.connection_snapshot.return_value = {"sample": ["host.test", "443", ["测试节点"]]}

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self._patch("config_dir", return_value=self.root)
        payload = b"proxies: []"
        self.digest = hashlib.sha256(payload).hexdigest()
        self.cache = self.root / "providers" / (self.digest + ".yaml")
        self.cache.parent.mkdir()
        self.cache.write_bytes(payload)
        self.image = self.root / "AntiWall-runtime-test" / session.PRIVATE_CORE_NAME
        self.plan = dict(command="configure", settings={"mode": "rule", "domestic": False},
                         choices={"system": ["分组", "测试节点"]}, rules=[], processes={},
                         files={"分组": self.digest}, internal_image=str(self.image))

    def test_verify_parent_real_windows_loopback_and_wrong_pid(self):
        with _pair() as (_, helper):
            session._verify_parent(helper, os.getpid())
            with self.assertRaises(RuntimeError):
                session._verify_parent(helper, 0)

    def test_frames_preserve_utf8_and_bound_lengths(self):
        with _pair() as (gui, helper):
            session._send(gui, self.plan)
            session._send(gui, {"command": "stop"})
            self.assertEqual(session._receive(helper), self.plan)
            self.assertEqual(session._receive(helper), {"command": "stop"})
            with patch.object(session, "_MAX_MESSAGE", 32):
                with self.assertRaises(ValueError):
                    session._send(gui, self.plan)
                for length in (0, 33):
                    gui.sendall(struct.pack("!I", length))
                    with self.assertRaises(ValueError):
                        session._receive(helper)
            gui.sendall(struct.pack("!I", 30) + b"short")
            gui.shutdown(socket.SHUT_WR)
            with self.assertRaises(ConnectionError):
                session._receive(helper)

    def test_plan_restricts_provider_paths_app_keys_and_internal_image(self):
        self.assertEqual(session._decode_plan(self.plan)[0], {"分组": self.cache})
        invalid = [{"files": {"分组": x}} for x in (
            "../" + self.digest, str(self.cache), self.digest + ".yaml",
            self.digest[:63], self.digest.upper(), "f" * 64)]
        invalid.extend([{"choices": {"bad,key": None}},
                        {"processes": {"system": []}}, {"processes": {"unknown": []}}])
        for path in (session.PRIVATE_CORE_NAME, self.root / session.PRIVATE_CORE_NAME,
                     self.image.with_name("other.exe"), self.root / ".." / self.image.parent.name / self.image.name,
                     self.root / "AntiWall-runtime-\n" / self.image.name,
                     Path(r"\\host.invalid\share") / self.image.parent.name / self.image.name):
            invalid.append({"internal_image": str(path)})
        for invalid_field in invalid:
            with self.subTest(invalid_field=invalid_field), self.assertRaises(ValueError):
                session._decode_plan(dict(self.plan, **invalid_field))
        self.factory.assert_not_called()

    def test_provider_file_resolving_outside_cache_is_rejected(self):
        # Model a redirection without creating links or requiring administrator rights.
        original_resolve = Path.resolve

        def redirected(path, *args, **kwargs):
            if path == self.cache:
                return self.root / "redirected.yaml"
            return original_resolve(path, *args, **kwargs)

        with patch.object(Path, "resolve", redirected), self.assertRaises(ValueError):
            session._profiles(self.plan["files"])
        with patch.object(Path, "resolve", return_value=self.root / "elsewhere"), self.assertRaises(ValueError):
            session._profiles(self.plan["files"])

    @contextmanager
    def _worker(self, *, disconnected=False):
        errors = []
        with _pair() as (gui, helper):
            def run():
                try:
                    session._run(helper)
                except BaseException as exc:
                    errors.append(exc)
                finally:
                    helper.close()

            thread = Thread(target=run)
            thread.start()
            try:
                yield gui
            finally:
                gui.close()
                thread.join(5)
                self.assertFalse(thread.is_alive(), "TUN worker did not exit on socket close")
            if errors and not (disconnected and isinstance(errors[0], ConnectionError)):
                raise errors[0]

    def test_session_configures_once_hot_reloads_and_acknowledges_stop_after_release(self):
        with self._worker() as gui:
            wrapper = session.TunSession()
            # Rendezvous is already established. Never enter the UAC path.
            wrapper.sock, wrapper.image = gui, self.image
            params = dict(profiles={"分组": self.cache}, choices=self.plan["choices"],
                          settings=self.plan["settings"], rules=[], tun_apps={})
            wrapper.configure(**params)
            wrapper.configure(**params)
            self.assertTrue(wrapper.healthy())
            self.core.configure.assert_called_once()
            self.assertEqual(self.core.configure.call_args.args[0], {"分组": self.cache})
            self.assertEqual(wrapper.connection_snapshot(), self.core.connection_snapshot.return_value)
            params["settings"] = {"mode": "global"}
            wrapper.configure(**params)
            self.assertEqual(self.core.configure.call_count, 2)
            self.core.mount.assert_called_once()
            self.ready.return_value = False
            wrapper.__exit__(None, None, None)
            self.assertFalse(wrapper.active)
            self.assertIsNone(wrapper.sock)
            self.core.__exit__.assert_called_once()

    def test_bad_command_before_mount_never_starts_core(self):
        with self._worker() as gui:
            session._send(gui, {"command": "invalid"})
            self.assertIn("error", session._receive(gui))
        self.factory.assert_not_called()

    def test_bad_request_preserves_healthy_session_and_next_stop_releases(self):
        with self._worker() as gui:
            session._send(gui, self.plan)
            self.assertEqual(session._receive(gui), {"ok": True})
            session._send(gui, {"command": "invalid"})
            self.assertIn("error", session._receive(gui))
            session._send(gui, dict(self.plan, files={"分组": "../not-a-cache"}))
            self.assertIn("error", session._receive(gui))
            self.core.configure.assert_called_once()
            self.core.__exit__.assert_not_called()
            session._send(gui, {"command": "stop"})
            self.assertEqual(session._receive(gui), {"ok": True})
            self.core.__exit__.assert_called_once()

    def test_disconnect_after_mount_releases_core(self):
        with self._worker(disconnected=True) as gui:
            session._send(gui, self.plan)
            self.assertEqual(session._receive(gui), {"ok": True})
            gui.shutdown(socket.SHUT_WR)
        self.core.mount.assert_called_once()
        self.core.__exit__.assert_called_once()

    def test_parent_disappearing_during_startup_prevents_late_mount(self):
        with _pair() as (gui, helper):
            session._send(gui, self.plan)
            gui.shutdown(socket.SHUT_WR)
            # Wait for EOF during setup to make the late-close check deterministic.
            observed = []
            def wait_for_eof(*args, **kwargs):
                observed.append(helper.recv(1, socket.MSG_PEEK))
            self.core.configure.side_effect = wait_for_eof
            session._run(helper)
            self.assertEqual(observed, [b""])
        self.core.configure.assert_called_once()
        self.core.mount.assert_not_called()
        self.core.__exit__.assert_called_once()

    def test_failed_configuration_omits_sensitive_os_error_and_cleans_up(self):
        self.core.configure.side_effect = OSError("private provider data")
        with self._worker() as gui:
            session._send(gui, self.plan)
            self.assertEqual(session._receive(gui), {"error": "OSError"})
        self.core.mount.assert_not_called()
        self.core.__exit__.assert_called_once()
