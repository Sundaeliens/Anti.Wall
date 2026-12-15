"""Windows TUN control channel. Real loopback sockets, no UAC or adapter changes."""

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import socket
import struct
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch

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
