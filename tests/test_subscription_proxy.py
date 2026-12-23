"""Subscription refresh through a cached node, using only local HTTP endpoints."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

if os.name == "nt":
    from antigravity_node_core import DedicatedCore
    from antigravity_routes import ClientRoutes
    from antigravity_subscription_update import SubscriptionBatch
    from antigravity_subscriptions import SubscriptionStore, _download


class Endpoint(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_CONNECT(self):
        self.server.tunnels.append(self.path)
        if self.server.reject_tunnel:
            self.send_error(403)
            return
        self.send_response_only(200)
        self.end_headers()
        self.handle_one_request()  # Simulate the HTTP site inside the Mihomo tunnel.

    def do_GET(self):
        path = urlsplit(self.path).path
        self.server.requests.append(path)
        if path == "/start":
            self.send_response(302)
            self.send_header("Location", self.server.redirect)
            self.end_headers()
        elif path == "/next":
            self.send_response(308)
            self.send_header("Location", "/final")
            self.end_headers()
        elif path == "/fail" or getattr(self.server, "offline", False):
            self.send_error(500)
        else:
            self.send_response(200)
            self.send_header("Subscription-Userinfo", "upload=30; download=100; total=1000")
            self.send_header("Content-Length", str(len(self.server.payload)))
            self.end_headers()
            self.wfile.write(self.server.payload)


@unittest.skipUnless(os.name == "nt" and (Path(os.environ.get("ProgramFiles", "")) /
                     "Clash Verge/verge-mihomo.exe").is_file(), "requires Windows and the local Mihomo core")
class SubscriptionProxyTests(unittest.TestCase):
    def server(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Endpoint)
        server.tunnels, server.requests = [], []
        server.reject_tunnel = False
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)
        return server

    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.origin, self.node = self.server(), self.server()
        self.source = f"http://127.0.0.1:{self.origin.server_port}"
        self.node.redirect = f"http://localhost:{self.origin.server_port}/next"
        profile = {"proxies": [{"type": "http", "name": "node", "server": "127.0.0.1",
                                "port": self.node.server_port}]}
        self.node.payload = self.origin.payload = json.dumps(profile).encode()
        self.origin.redirect = self.node.redirect
        store = SubscriptionStore(data_dir=folder.name)
        seed = {"name": "seed", "id": "seed", "kind": "url", "source": self.source + "/start",
                "cache": store._store_payload(self.node.payload)}
        store.save([seed])
        self.routes = ClientRoutes(store, ports={k: 0 for k in ("antigravity", "claude", "codex")})
        self.addCleanup(self.routes.close)
        self.routes.load()

    def test_quota_uses_one_isolated_listener_even_with_system_proxy_bypass(self):
        from antigravity_traffic import DEFAULT_QUOTA, TrafficMonitor
        meter = TrafficMonitor(self.routes.store)
        self.addCleanup(meter.close)
        meter.routes = self.routes
        meter.subscriptions(self.routes.entries)
        meter.configure(dict(DEFAULT_QUOTA, via=dict(subscription="seed", node="node"), allow_http=True))
        with patch.dict(os.environ, {"NO_PROXY": "*"}):
            meter.refresh(automatic=True)
            for task in meter.node_batches:
                task.result(timeout=15)
            meter._collect()
        self.assertFalse(meter.using_node())
        self.assertEqual(meter.snapshot({})["rows"][0]["used"], 130)
        self.assertEqual(self.node.requests, ["/start", "/next", "/final"])
        self.assertFalse(self.origin.requests)
        self.assertFalse(self.routes.cores)

    def test_proxy_redirects_add_and_refresh_with_all_clients_off(self):
        routes = self.routes
        extra = {"id": "new", "name": "new", "kind": "url", "source": self.source + "/new"}
        with patch.dict(os.environ, {"NO_PROXY": "*"}):
            routes.save_subscriptions(routes.entries + [extra], {"seed"}, download_via=("seed", "node"))
        self.assertEqual(self.node.requests, ["/start", "/next", "/final", "/new"])
        self.assertFalse(self.origin.requests)
        self.assertEqual(len(routes.entries), 2)
        self.assertFalse(routes.cores)
        with patch("antigravity_routes.DedicatedCore", side_effect=AssertionError("unexpected core")):
            routes.save_subscriptions(routes.entries, (), download_via=("seed", "node"))

    def test_failure_keeps_manifest_and_never_retries_direct(self):
        routes = self.routes
        routes.select("codex", ("seed", "node"), enable=True)
        active = routes.cores["codex"]
        before = routes.store.config.read_bytes()
        proposed = [dict(routes.entries[0], source=self.source + "/fail")]
        temporary = DedicatedCore(profiles=routes.profiles, port=0)
        with patch("antigravity_routes.DedicatedCore", return_value=temporary):
            with patch.dict(os.environ, {"NO_PROXY": "*"}), self.assertRaises(ValueError):
                routes.save_subscriptions(proposed, {"seed"}, download_via=("seed", "node"))
        self.assertIsNotNone(temporary.process.poll())
        self.assertFalse(temporary.workdir.exists())
        self.assertEqual(self.node.requests, ["/fail"])
        self.assertFalse(self.origin.requests)
        self.assertEqual(routes.store.config.read_bytes(), before)
        self.assertEqual(routes.entries[0]["source"], self.source + "/start")
        self.assertIs(routes.cores["codex"], active)
        self.assertIsNone(active.process.poll())
        self.assertEqual(active.selected(), ("seed", "node"))

    def test_default_download_still_uses_local_bypass(self):
        with patch.dict(os.environ, {"NO_PROXY": "*"}):
            self.routes.save_subscriptions(self.routes.entries, {"seed"})
        self.assertEqual(self.origin.requests, ["/start", "/next", "/final"])
        self.assertFalse(self.node.requests)

    def test_local_failure_uses_cached_node_even_with_all_switches_off(self):
        self.origin.offline = True
        self.routes.save_subscriptions(self.routes.entries, {"seed"})
        self.assertEqual(self.origin.requests, ["/start", "/next", "/final"])
        self.assertEqual(self.node.requests, ["/start", "/next", "/final"])
        self.assertGreater(self.routes.store.load()[0]["updated_at"], 0)
        self.assertFalse(self.routes.cores)

    def test_auto_refresh_keeps_active_core_and_loads_new_nodes_on_demand(self):
        routes = self.routes
        routes.select("codex", ("seed", "node"), enable=True)
        active = routes.cores["codex"]
        old_profiles = active.profiles.copy()
        self.origin.offline = True
        changed = json.loads(self.node.payload)
        changed["proxies"].append(dict(changed["proxies"][0], name="second"))
        self.node.payload = json.dumps(changed).encode()
        work = SubscriptionBatch(routes)
        with patch.object(active, "reload_profiles", wraps=active.reload_profiles) as reload:
            quotas, groups = work.publish(routes, work.automatic(), None)
            self.assertEqual(groups, {"seed"})
            self.assertIn("seed", quotas)
            self.assertEqual(routes.catalog["seed"], ["node", "second"])
            self.assertEqual(active.profiles, old_profiles)
            self.assertEqual(active.selected(), ("seed", "node"))
            reload.assert_not_called()
            routes.store.prune(routes.entries)
            routes.select("codex", ("seed", "second"))
            self.assertEqual(active.selected(), ("seed", "second"))
            reload.assert_called_once()

    def test_https_uses_connect_with_no_proxy_wildcard(self):
        self.node.reject_tunnel = True
        with patch.dict(os.environ, {"NO_PROXY": "*"}), self.assertRaises(ValueError):
            _download(f"https://localhost:{self.origin.server_port}/private", self.node.server_port)
        self.assertEqual(self.node.tunnels, [f"localhost:{self.origin.server_port}"])
        self.assertFalse(self.origin.requests)


if __name__ == "__main__":
    unittest.main()
