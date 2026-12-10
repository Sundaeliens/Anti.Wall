"""Persistence, isolation and process launch contracts for user-defined apps."""

import concurrent.futures
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from antigravity_clients import launch_client
from antigravity_routes import CLIENT_PORTS, ClientRoutes
from antigravity_subscriptions import SubscriptionStore


class CustomAppTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.store = SubscriptionStore(data_dir=self.root / "config", verge_dir=self.root / "verge")
        self.store.data_dir.mkdir()
        self.routes = ClientRoutes(self.store)
        self.paths = []
        for name in ("Program One.exe", "Program Two.exe", "Program Three.exe"):
            path = self.root / name
            path.touch()
            self.paths.append(path)
        presets = patch("antigravity_routes.configured_app_path", return_value=None)
        presets.start()
        self.addCleanup(presets.stop)

    def test_migrate_add_edit_delete_then_reopen(self):
        legacy = {"codex": {"node": "old", "subscription": "sub-1"}}
        self.routes.prefs_path.write_text(json.dumps(legacy), encoding="utf8")
        self.routes.load()
        with socket.socket() as other_service:
            other_service.bind(("127.0.0.1", 0))
            busy = other_service.getsockname()[1]
            with patch("antigravity_routes.FIRST_CUSTOM_PORT", busy):
                key = self.routes.add_app("程序 A", self.paths[0])
                self.assertNotEqual(self.routes.ports[key], busy)
        port = self.routes.ports[key]
        self.routes.entries = [{"id": "sub-1", "name": "nodes"}]
        self.routes.remember(key, ("nodes", "old"))
        second = self.routes.add_app("程序 B", self.paths[1], "chromium")
        self.assertNotEqual(port, self.routes.ports[second])
        self.routes.edit_app(key, "改名", self.paths[2], "env")
        reopened = ClientRoutes(self.store)
        reopened.load()
        self.assertEqual(reopened.ports[key], port)
        self.assertEqual(reopened.apps[key]["name"], "改名")
        self.assertEqual(reopened.app_path(key), self.paths[2])
        self.assertEqual(reopened.prefs[key], legacy["codex"])
        self.assertEqual(reopened.prefs["codex"], legacy["codex"])
        self.assertEqual({k: reopened.ports[k] for k in CLIENT_PORTS}, CLIENT_PORTS)
        with self.assertRaisesRegex(ValueError, "已添加"):
            reopened.add_app("Duplicate", self.paths[2])
        reopened.cores[key] = MagicMock()
        with self.assertRaisesRegex(ValueError, "先关闭"):
            reopened.remove_app(key)
        with self.assertRaisesRegex(ValueError, "先关闭"):
            reopened.edit_app(key, "another", self.paths[0])
        reopened.disable(key)
        with patch("antigravity_routes.atomic_write", side_effect=OSError("read only")):
            with self.assertRaises(OSError):
                reopened.remove_app(key)
        self.assertIn(key, reopened.apps)
        reopened.remove_app(key)
        new = reopened.add_app("程序 A", self.paths[2])
        self.assertGreater(reopened.ports[new], port)
        self.assertNotIn(key, reopened.prefs)
        self.assertNotIn(key, reopened.apps)
        self.assertIn(second, reopened.apps)
        self.assertNotEqual(key, new)

    def test_parse_failure_preserves_existing_apps_and_bad_configuration(self):
        self.routes.load()
        key = self.routes.add_app("First", self.paths[0])
        reopened = ClientRoutes(self.store)
        with patch.object(self.store, "load", side_effect=ValueError("bad subscription")):
            with self.assertRaisesRegex(ValueError, "bad subscription"):
                reopened.load()
        self.assertIn(key, reopened.apps)
        reopened.add_app("Second", self.paths[1])
        self.assertIn(key, reopened.prefs["applications"])
        broken = b'{"applications":null}'
        reopened.prefs_path.write_bytes(broken)
        with self.assertRaises(ValueError):
            reopened.load()
        with self.assertRaises(ValueError):
            reopened.add_app("Third", self.paths[2])
        self.assertEqual(reopened.prefs_path.read_bytes(), broken)

    def test_concurrent_additions_get_independent_ports_and_ids(self):
        self.routes.load()
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            keys = list(pool.map(lambda p: self.routes.add_app(p.stem, p), self.paths[:2]))
        self.assertEqual(len(set(keys)), 2)
        self.assertNotEqual(self.routes.ports[keys[0]], self.routes.ports[keys[1]])
        reopened = ClientRoutes(self.store)
        reopened.load()
        self.assertEqual(reopened.apps, self.routes.apps)

    def test_launch_uses_only_requested_chromium_flags_and_child_environment(self):
        self.routes.load()
        for mode, path in zip(("env", "chromium"), self.paths):
            key = self.routes.add_app(path.stem, path, mode)
            core = MagicMock()
            self.routes.cores[key] = core
            core.launch.side_effect = lambda **kw: launch_client(
                key, kw["app_exe"], self.routes.ports[key], launch_mode=kw["launch_mode"], name=kw["name"])
            with patch("antigravity_clients._desktop_running", return_value=False), \
                    patch("antigravity_clients.subprocess.Popen") as popen, \
                    patch.dict("antigravity_clients._launched", clear=True):
                popen.return_value.wait.side_effect = subprocess.TimeoutExpired("mock", 0.5)
                self.routes.launch(key)
                argv, = popen.call_args.args
                env = popen.call_args.kwargs["env"]
                proxy = f"http://127.0.0.1:{self.routes.ports[key]}"
                self.assertEqual(argv, [str(path)] + (["--proxy-server=" + proxy] if mode == "chromium" else []))
                self.assertEqual(env["HTTP_PROXY"], proxy)
                self.assertEqual(env["HTTPS_PROXY"], proxy)
                self.assertEqual(env["ALL_PROXY"], proxy)


if __name__ == "__main__":
    unittest.main()
