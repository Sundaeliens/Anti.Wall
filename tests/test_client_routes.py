"""Exercise all three listeners with independent loopback-only HTTP proxy endpoints."""

import http.client
import json
import os
from pathlib import Path
import socket
from socketserver import StreamRequestHandler, ThreadingTCPServer
import subprocess
import tempfile
from threading import Thread
import unittest
from unittest.mock import Mock, patch


if os.name == "nt":
    from antigravity_node_picker import initial_choice, read_choice
    from antigravity_routes import ClientRoutes
    from antigravity_subscriptions import SubscriptionStore


@unittest.skipUnless(os.name == "nt", "Windows picker")
class LegacyChoiceTests(unittest.TestCase):
    def test_restore_only_unambiguous_saved_nodes(self):
        catalog = {"A": ["shared"], "B": ["shared", "unique"]}
        for saved, expected in (
            ("shared", None),
            ("missing", None),
            ({"group": "missing", "node": "unique"}, None),
            ({"group": "A", "node": "shared"}, ("A", "shared")),
            ("unique", ("B", "unique")),
        ):
            with self.subTest(saved=saved), tempfile.TemporaryDirectory() as folder:
                store = Mock(data_dir=Path(folder))
                store.load.return_value = [{"id": name, "name": name} for name in catalog]
                routes = ClientRoutes(store)
                path = store.data_dir / "selected.json"
                path.write_text(json.dumps(saved), encoding="utf-8")
                with patch("antigravity_node_picker.choice_file", return_value=path), \
                        patch.object(routes, "read_catalog", return_value=catalog):
                    routes.load(legacy=read_choice())
                self.assertEqual(routes.choice("antigravity"), expected)
                self.assertEqual(routes.prefs_path.exists(), expected is not None)

    def test_initial_choice_never_redirects_an_unknown_subscription(self):
        catalog = {"A": ["shared"], "B": ["shared", "unique"]}
        self.assertEqual(initial_choice(catalog, None, "unique"), ("B", "unique", ""))
        self.assertEqual(initial_choice(catalog, "missing", "unique")[1], "")
        self.assertEqual(initial_choice(catalog, None, "shared")[1], "")


class MarkerProxy(StreamRequestHandler):
    def headers(self):
        first = self.rfile.readline()
        while self.rfile.readline().strip():
            pass
        return first

    def handle(self):
        self.connection.settimeout(4)
        first = self.headers()
        if first.startswith(b"CONNECT "):
            self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            self.headers()
        body = self.server.marker.encode()
        self.wfile.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " +
                         str(len(body)).encode() + b"\r\n\r\n" + body)


@unittest.skipUnless(os.name == "nt" and (Path(os.environ.get("ProgramFiles", "")) /
                     "Clash Verge/verge-mihomo.exe").is_file(), "requires Windows and the installed Mihomo core")
class ClientRouteTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        store = SubscriptionStore(data_dir=folder.name, verge_dir=Path(folder.name) / "verge")
        ports = {}
        entries = []
        for client in ("claude", "codex", "antigravity"):
            server = ThreadingTCPServer(("127.0.0.1", 0), MarkerProxy)
            server.marker = client
            server.daemon_threads = True
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(server.server_close)
            self.addCleanup(thread.join, 2)
            self.addCleanup(server.shutdown)
            profiles = {"proxies": [{"type": "http", "server": "127.0.0.1",
                                     "port": server.server_address[1], "name": "same-name"}]}
            digest = store._store_payload(json.dumps(profiles).encode())
            entries.append({"name": client, "id": client, "kind": "clash", "source": client + ".yaml",
                            "cache": digest})
            with socket.socket() as slot:
                slot.bind(("127.0.0.1", 0))
                ports[client] = slot.getsockname()[1]
        store.save(entries)
        self.routes = ClientRoutes(store, ports)
        self.addCleanup(self.routes.close)
        self.routes.load(legacy=("antigravity", "same-name"))

    def marker(self, client):
        connection = http.client.HTTPConnection("127.0.0.1", self.routes.ports[client], timeout=4)
        try:
            connection.request("GET", "http://127.0.0.1:1/route-check")
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            return response.read().decode()
        finally:
            connection.close()

    def test_simultaneous_routes_and_single_switch(self):
        routes = self.routes
        self.assertTrue(all(not state["enabled"] for state in routes.states().values()))
        self.assertEqual(routes.choice("antigravity"), ("antigravity", "same-name"))
        for client in routes.ports:
            routes.select(client, (client, "same-name"), enable=True)
        self.assertEqual([self.marker(c) for c in routes.ports], list(routes.ports))
        routes.select("claude", ("codex", "same-name"))
        self.assertEqual(self.marker("claude"), "codex")
        routes.disable("codex")
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", routes.ports["codex"]), timeout=0.2)
        self.assertEqual(self.marker("claude"), "codex")
        self.assertEqual(self.marker("antigravity"), "antigravity")
        routes.select("codex", None, enable=True)
        self.assertEqual(self.marker("codex"), "codex")
        # Subscription identity survives a rename. Removal disables only its users.
        entries = [dict(e) for e in routes.entries if e["id"] != "antigravity"]
        for e in entries:
            if e["id"] == "codex":
                e["name"] = "renamed"
        routes.save_subscriptions(entries, ())
        self.assertFalse(routes.states()["antigravity"]["enabled"])
        self.assertEqual(routes.choice("claude"), ("renamed", "same-name"))
        self.assertEqual(self.marker("claude"), "codex")
        self.assertEqual(self.marker("codex"), "codex")
        routes.close()
        reopened = ClientRoutes(routes.store, routes.ports)
        reopened.load()
        self.assertEqual(reopened.choice("codex"), ("renamed", "same-name"))
        self.assertTrue(all(not state["enabled"] for state in reopened.states().values()))

    def test_failed_enable_and_subscription_save_leave_other_routes_available(self):
        routes = self.routes
        routes.select("claude", ("claude", "same-name"), enable=True)
        with socket.socket() as occupied:
            occupied.bind(("127.0.0.1", routes.ports["codex"]))
            occupied.listen()
            with self.assertRaises(RuntimeError):
                routes.select("codex", ("codex", "same-name"), enable=True)
        self.assertFalse(routes.states()["codex"]["enabled"])
        renamed = [dict(entry, name="new" if entry["id"] == "claude" else entry["name"])
                   for entry in routes.entries]
        with patch.object(routes.store, "save", side_effect=OSError("read-only")):
            with self.assertRaises(OSError):
                routes.save_subscriptions(renamed, ())
        self.assertEqual(routes.choice("claude"), ("claude", "same-name"))
        self.assertEqual(self.marker("claude"), "claude")

    def test_timeout_after_switch_rolls_back_both_saved_and_real_node(self):
        routes = self.routes
        original = ("codex", "same-name")
        routes.select("codex", original, enable=True)
        core = routes.cores["codex"]
        request = core._request
        switched = []
        def fail_once(method, path, *args, **kwargs):
            if method == "DELETE" and path == "/connections" and not switched:
                switched.append(core.selected())
                raise TimeoutError("private request")
            return request(method, path, *args, **kwargs)
        with patch.object(core, "_request", side_effect=fail_once):
            with self.assertRaisesRegex(RuntimeError, "已回滚"):
                routes.select("codex", ("claude", "same-name"))
        self.assertEqual(switched, [("claude", "same-name")])
        self.assertEqual(routes.choice("codex"), original)
        self.assertEqual(core.selected(), original)
        self.assertEqual(self.marker("codex"), "codex")

    def test_save_failure_after_switch_restores_live_and_persisted_choices(self):
        routes = self.routes
        original = ("codex", "same-name")
        routes.select("codex", original, enable=True)
        before = routes.prefs_path.read_bytes()
        with patch("antigravity_routes.atomic_write", side_effect=OSError("full")):
            with self.assertRaisesRegex(RuntimeError, "已回滚"):
                routes.select("codex", ("claude", "same-name"))
        self.assertEqual(routes.prefs_path.read_bytes(), before)
        self.assertEqual(routes.choice("codex"), original)
        self.assertEqual(routes.cores["codex"].selected(), original)
        self.assertEqual(self.marker("codex"), "codex")

    def test_unverified_rollback_stops_only_affected_listener(self):
        routes = self.routes
        for app in ("antigravity", "codex"):
            routes.select(app, (app, "same-name"), enable=True)
        core = routes.cores["codex"]
        request = core._request
        def fail_delete(method, path, *args, **kwargs):
            if method == "DELETE":
                raise TimeoutError("private detail")
            return request(method, path, *args, **kwargs)
        with patch.object(core, "_request", side_effect=fail_delete):
            with self.assertRaisesRegex(RuntimeError, "已停止"):
                routes.select("codex", ("claude", "same-name"))
        self.assertNotIn("codex", routes.cores)
        self.assertIsNotNone(core.process.poll())
        self.assertEqual(routes.choice("codex"), ("codex", "same-name"))
        self.assertEqual(self.marker("antigravity"), "antigravity")

    def test_two_custom_apps_with_other_listeners_and_shared_node_names(self):
        routes = self.routes
        ids = []
        for name in ("first", "second"):
            path = routes.store.data_dir / (name + ".exe")
            path.touch()
            ids.append(routes.add_app(name, str(path)))
        for client, group in zip(["codex"] + ids, ("codex", "claude", "antigravity")):
            routes.select(client, (group, "same-name"), enable=True)
        self.assertEqual([self.marker(client) for client in ids], ["claude", "antigravity"])
        routes.disable(ids[0])
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", routes.ports[ids[0]]), timeout=0.2)
        routes.remove_app(ids[0])
        self.assertEqual(self.marker(ids[1]), "antigravity")
        self.assertEqual(self.marker("codex"), "codex")

    def test_generic_windows_app_and_its_child_reach_selected_node(self):
        root = self.routes.store.data_dir
        compiler = Path(os.environ["SystemRoot"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
        if not compiler.is_file():
            self.skipTest("requires Windows .NET Framework compiler")
        # An isolated, proxy-aware EXE exercises the exact launch path and a
        # real child process without opening any of the user's desktop apps.
        source = root / "ParentAndChild.cs"
        source.write_text("""
using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Threading;
class Probe {
    static int Main(string[] args) {
        string role = args.Length == 0 ? "parent" : "child";
        string proxy = Environment.GetEnvironmentVariable("HTTP_PROXY");
        string result = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, role + ".txt");
        try {
            using (var web = new WebClient()) {
                web.Proxy = new WebProxy(proxy, false);
                string reply = web.DownloadString("http://192.0.2.1:1/route-check");
                File.WriteAllText(result, proxy + " " + reply);
            }
            if (role == "parent") {
                var info = new ProcessStartInfo(Process.GetCurrentProcess().MainModule.FileName, "child");
                info.UseShellExecute = false;
                using (var child = Process.Start(info)) {
                    child.WaitForExit();
                    Thread.Sleep(650);
                    return child.ExitCode;
                }
            }
            return 0;
        } catch (Exception e) {
            File.WriteAllText(result, e.ToString());
            return 1;
        }
    }
}
""", encoding="utf8")
        exe = root / "FixtureApp.exe"
        subprocess.run([str(compiler), "/nologo", "/target:winexe", "/out:" + str(exe), str(source)],
                       capture_output=True, check=True, timeout=30, creationflags=subprocess.CREATE_NO_WINDOW)
        key = self.routes.add_app("Proxy-aware fixture", str(exe))
        self.routes.select(key, ("codex", "same-name"), enable=True)
        try:
            self.routes.launch(key)
        except RuntimeError:
            if (root / "parent.txt").exists():
                self.fail((root / "parent.txt").read_text(encoding="utf8"))
            raise
        process = self.routes.cores[key].app
        try:
            code = process.wait(timeout=12)
            self.assertEqual(code, 0, [(p.name, p.read_text(encoding="utf8")) for p in root.glob("*.txt")])
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)
        expected = "http://127.0.0.1:%d codex" % self.routes.ports[key]
        for role in ("parent", "child"):
            self.assertEqual((root / (role + ".txt")).read_text(encoding="utf8"), expected)


if __name__ == "__main__":
    unittest.main()
