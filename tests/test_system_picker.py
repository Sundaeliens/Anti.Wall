"""End-to-end picker command tests. Loopback traffic and synthetic LAN settings."""

from contextlib import closing, ExitStack
from datetime import date
import http.client
import json
import os
from pathlib import Path
from queue import Queue
import sys
import tempfile
from threading import Thread
from time import monotonic, sleep
from unittest import TestCase, skipUnless
from unittest.mock import patch

if os.name == "nt":
    from antigravity_domains import history_path, read_day
    from antigravity_node_picker import serve
    from antigravity_node_core import _available_port
    from antigravity_subscriptions import SubscriptionStore
    from antigravity_winproxy import _Settings
    if __package__:
        from .test_core_coexistence import local_node
    else:
        from test_core_coexistence import local_node


@skipUnless(os.name == "nt", "Windows controller")
class SystemPickerTests(TestCase):
    def test_portable_routing_from_ui_commands(self):
        bundled = Path(__file__).resolve().parents[1] / "Antigravity便携版" / "core"
        if not (bundled / "mihomo.exe").is_file():
            self.skipTest("portable core unavailable")
        with ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            nodes = [stack.enter_context(local_node(name)) for name in ("system", "first", "second")]
            store = SubscriptionStore(data_dir=root, verge_dir=root / "no-verge")
            # The fixture models a cached provider only. Never contact provider.invalid.
            from antigravity_subscription_update import save_schedule, DEFAULT_SCHEDULE
            save_schedule(root, dict(DEFAULT_SCHEDULE, enabled=False))
            digest = store._store_payload(json.dumps({"proxies": nodes}).encode())
            store.save([dict(id="A", name="local", kind="url", source="https://provider.invalid/test",
                             cache=digest)])
            stack.enter_context(patch.object(sys, "frozen", True, create=True))
            stack.enter_context(patch("antigravity_node_core.core_dir", return_value=bundled))
            stack.enter_context(patch("antigravity_subscriptions.SubscriptionStore", return_value=store))
            fetch = stack.enter_context(patch("antigravity_traffic.fetch_quota",
                return_value=dict(used=42, total=1000, updated=100, expire=None)))
            stack.enter_context(patch("antigravity_node_picker.read_choice", return_value=None))
            stack.enter_context(patch("antigravity_routes.configured_app_path", return_value=None))
            stack.enter_context(patch("antigravity_system.autostart_enabled", return_value=False))
            stack.enter_context(patch("antigravity_system.set_autostart", side_effect=AssertionError))
            port = _available_port(0)
            stack.enter_context(patch("antigravity_system.SYSTEM_PORT", port))
            adapter = stack.enter_context(patch("antigravity_winproxy._WinInet")).return_value
            before = _Settings(3, "127.0.0.1:9999", "<local>", "")
            adapter.read.return_value = before
            adapter.write.side_effect = lambda s: setattr(adapter.read, "return_value", s)
            commands, events = Queue(), Queue()

            def receive(key, done=False):
                while True:
                    item = events.get(timeout=14)
                    self.assertNotIn(item[0], ("startup_error", "fatal", "failed"), item)
                    if item[0] == key and (not done or item[-1]):
                        return item

            def action(name, value):
                commands.put((name, value))
                return receive("system_snapshot", done=True)[1]

            def probe(host):
                with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=3)) as conn:
                    conn.request("GET", "http://" + host + "/marker")
                    reply = conn.getresponse()
                    self.assertEqual(reply.status, 200)
                    return reply.read().decode()

            thread = Thread(target=serve, args=(commands, events))
            thread.start()
            try:
                self.assertIn("local", receive("ready")[2])
                self.assertFalse(receive("system_snapshot")[1]["enabled"])
                self.assertTrue(receive("traffic")[1]["syncing"])
                self.assertEqual(receive("traffic")[1]["rows"][0]["used"], 42)
                fetch.return_value = dict(used=54, total=1000, updated=102, expire=None)
                commands.put(("refresh_traffic", None))
                self.assertTrue(receive("traffic")[1]["syncing"])
                self.assertEqual(receive("traffic")[1]["rows"][0]["used"], 54)
                commands.put(("apply", ("codex", ("local", "first"))))
                self.assertFalse(receive("state")[1]["codex"]["enabled"])
                action("save_rules", [dict(domain="app.test", kind="suffix", target="codex")])
                action("system_apply", ("local", "system"))
                commands.put(("system_enable", (None, False)))
                receive("proxy_conflict")
                adapter.write.assert_not_called()
                self.assertTrue(action("system_enable", (None, True))["enabled"])
                self.assertEqual(adapter.read().server, f"127.0.0.1:{port}")
                # Hold a tunnel open through the local marker until the actual
                # kernel snapshot passes through the controller into SQLite.
                with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=3)) as tunnel:
                    tunnel.set_tunnel("monitor.test", 443)
                    tunnel.connect()
                    deadline = monotonic() + 4
                    while monotonic() < deadline:
                        matches = [row for row in read_day(history_path(root), date.today().isoformat())
                                   if row["host"] == "monitor.test"]
                        if matches:
                            break
                        sleep(.05)
                    self.assertEqual(len(matches), 1)
                    self.assertEqual(matches[0]["source"], "系统代理")
                    self.assertIn("local / system", matches[0]["route"])
                action("domain_rule", ("monitor.test", "codex"))
                self.assertEqual(probe("monitor.test"), "first")
                commands.put(("domain_enable", False))
                self.assertFalse(receive("domain_enabled")[1])
                receive("domain_done")
                commands.put(("domain_clear", None))
                receive("domain_done")
                self.assertEqual(read_day(history_path(root), date.today().isoformat()), [])
                self.assertEqual(probe("unmatched.test"), "system")
                self.assertEqual(probe("api.app.test"), "first")
                commands.put(("apply", ("codex", ("local", "second"))))
                receive("state")
                receive("system_snapshot")
                self.assertEqual(probe("api.app.test"), "second")
                action("system_mode", "global")
                self.assertEqual(probe("api.app.test"), "system")
                action("system_mode", "direct")
                self.assertEqual(probe("127.0.0.1:" + str(nodes[1]["port"])), "first")
                self.assertFalse(action("system_disable", None)["enabled"])
                self.assertEqual(adapter.read(), before)
                action("system_enable", (None, True))
            finally:
                commands.put(("close", None))
                thread.join(15)
                self.assertFalse(thread.is_alive())
            self.assertEqual(adapter.read(), before)
            self.assertFalse((root / "system-proxy.restore").exists())
            self.assertEqual(json.loads((root / "system-proxy.json").read_text())["choice"]["subscription"], "A")
            self.assertEqual(json.loads((root / "rules.json").read_text())[0]["target"], "codex")
