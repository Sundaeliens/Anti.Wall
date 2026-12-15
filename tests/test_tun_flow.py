"""TUN integration without modifying a single OS route or requesting elevation."""

from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

from antigravity_route_log import RouteJournal
from antigravity_routes import ClientRoutes
from antigravity_system import SystemProxy, DEFAULT_SETTINGS, validate_settings, _exceptions
from antigravity_system_core import _plan
from antigravity_tun_core import TunCore, _excluded


INTERNAL = r"C:\Users\test\AppData\Local\Temp\AntiWall-runtime-123\AntiWall.Core.exe"
PROCESSES = {"codex": [r"C:\Test\Codex.exe", r"C:\Test\tools\service.exe"]}
RULES = [dict(domain="cloud.test", kind="suffix", target="reject")]


class TunRoutingTests(unittest.TestCase):
    def test_app_priority_in_all_modes(self):
        for mode in ("direct", "rule", "global"):
            lines, groups = _plan(dict(DEFAULT_SETTINGS, mode=mode), RULES,
                                  {"system": ("local", "A"), "codex": ("local", "B")},
                                  {"local": "group"}, {"local": ["A", "B"]},
                                  tun_apps=PROCESSES, internal_image=INTERNAL)
            self.assertTrue(lines[0].startswith("PROCESS-PATH-REGEX,"))
            self.assertTrue(lines[0].endswith(",DIRECT"))
            pos = lines.index(r"PROCESS-PATH,C:\Test\Codex.exe,跟随 Codex")
            self.assertLess(lines.index("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"), pos)
            self.assertLess(lines.index("DST-PORT,53,DIRECT"), pos)
            self.assertEqual(groups["跟随 Codex"], "group | B")
            self.assertEqual(lines[-1], "MATCH,DIRECT" if mode == "direct" else "MATCH,系统节点")
            if mode == "rule":
                self.assertGreater(lines.index("DOMAIN-SUFFIX,cloud.test,REJECT"), pos)
            else:
                self.assertNotIn("DOMAIN-SUFFIX,cloud.test,REJECT", lines)

    def test_missing_app_node_is_never_redirected_to_default(self):
        lines, _ = _plan(DEFAULT_SETTINGS, [], {"system": ("a", "B")}, {"a": "key"}, {"a": ["B"]},
                         tun_apps=PROCESSES, internal_image=INTERNAL)
        self.assertIn(r"PROCESS-PATH,C:\Test\Codex.exe,REJECT", lines)
        self.assertEqual(lines[-1], "MATCH,系统节点")

    def test_network_exclusions_and_wininet_differ_by_format(self):
        data = validate_settings({"bypass": ["corp.test", "203.0.113.0/24", "2001:db8::/32", "10.1.2.3"]})
        self.assertEqual(list(_exceptions(data)), ["corp.test", "*.corp.test", "10.1.2.3"])
        excluded = _excluded(data["bypass"])
        self.assertIn("203.0.113.0/24", excluded)
        self.assertIn("2001:db8::/32", excluded)
        self.assertNotIn("10.1.2.3/32", excluded)
        for text in ("0.0.0.0/0", "::/0", "10.1.1.1/16", "https://bad.test", "10.1.0.0/33"):
            with self.assertRaises(ValueError):
                validate_settings({"bypass": [text]})

    def test_real_engine_accepts_tun_plan_with_adapter_off(self):
        if not TunCore(profiles={}).core_source.is_file():
            self.skipTest("Requires local Mihomo")
        with TunCore(profiles={}) as core:
            core.configure({}, dict(DEFAULT_SETTINGS, domestic=False), RULES, {},
                           tun_apps=PROCESSES, internal_image=INTERNAL)
            adapter = core._adapter()
            self.assertFalse(adapter["enable"])
            self.assertEqual(adapter["device"], "AntiWallTun")
            self.assertEqual(adapter["dns-mode"], "disabled")
            self.assertEqual(adapter["dns-hijack"], [])
            self.assertIn("10.0.0.0/8", adapter["route-exclude-address"])
            rules = core._request("GET", "/rules")["rules"]
            self.assertTrue(any(r["type"] == "ProcessPath" and r["proxy"] == "REJECT" for r in rules))
            self.assertEqual(json.loads(core._active[0])["listeners"], [])

    def test_mount_order_and_close_on_simulated_worker(self):
        core = TunCore(profiles={})
        adapter = {"device": "AntiWallTun", "auto-route": True, "auto-detect-interface": True,
                   "dns-mode": "disabled", "enable": False}
        core._active = json.dumps({"tun": adapter}), {}
        core.process = Mock()
        core.process.poll.return_value = None
        core._request = Mock()
        core._adapter = Mock(side_effect=[adapter, dict(adapter, enable=True)])
        with patch("antigravity_tun_core.tun_ready", return_value=True), \
                patch("antigravity_tun_core.check_conflicts") as check:
            core.mount()
            check.assert_called_once()
            self.assertTrue(core.mounted)
            self.assertTrue(json.loads(core._active[0])["tun"]["enable"])
            core.__exit__(None, None, None)
        self.assertEqual([c.args[2]["tun"]["enable"] for c in core._request.call_args_list], [True, False])

    def test_provider_integrity_and_live_selector_changes_without_mount(self):
        if not TunCore(profiles={}).core_source.is_file():
            self.skipTest("Requires local Mihomo")
        with tempfile.TemporaryDirectory() as folder:
            data = json.dumps({"proxies": [
                dict(name=n, type="http", server="127.0.0.1", port=30001 + i)
                for i, n in enumerate(["one", "two"])]}).encode("utf-8")
            path = Path(folder) / (hashlib.sha256(data).hexdigest() + ".yaml")
            path.write_bytes(data)
            profiles = {"group": path}
            choices = {"system": ("group", "one"), "codex": ("group", "two")}
            with TunCore(profiles=profiles) as core:
                for node in ("two", "one"):
                    choices["codex"] = ("group", node)
                    core.configure(profiles, dict(DEFAULT_SETTINGS, domestic=False), RULES, choices,
                                   tun_apps=PROCESSES, internal_image=INTERNAL)
                    actual = core._request("GET", "/proxies")["proxies"]
                    self.assertTrue(actual["跟随 Codex"]["now"].endswith(" | " + node))
                    self.assertTrue(actual["系统节点"]["now"].endswith(" | one"))
                    self.assertFalse(core._adapter()["enable"])
                path.write_bytes(data + b" ")
                with self.assertRaisesRegex(ValueError, "缓存内容"):
                    core.configure(profiles, DEFAULT_SETTINGS, RULES, choices,
                                   tun_apps=PROCESSES, internal_image=INTERNAL)

    def test_tun_logs_only_sampled_tun_rows(self):
        core = TunCore(profiles={})
        core._request = Mock(return_value={"connections": [
            dict(id="1", metadata={"type": "Tun", "host": "cloud.test", "destinationPort": 443},
                 chains=["node", "跟随 Codex"], rule="ProcessPath", rulePayload=INTERNAL),
            dict(id="2", metadata={"type": "HTTP"}, chains=["other"]) ]})
        with tempfile.TemporaryDirectory() as folder:
            journal = RouteJournal(Path(folder))
            journal.set_app_names({"tun": "TUN 虚拟网卡"})
            journal.poll({"tun": core})
            text = journal.path.read_text(encoding="utf-8")
            self.assertIn("虚拟网卡=AntiWallTun | 目标=cloud.test:443", text)
            self.assertIn("进程规则 → 跟随 Codex → node", text)
            self.assertNotIn("other", text)
            self.assertNotIn(INTERNAL, text)


class TunCoordinatorTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.win = stack.enter_context(patch("antigravity_system.WinProxy")).return_value
        self.win.conflict.return_value = False
        self.factory = stack.enter_context(patch("antigravity_tun_session.TunSession"))
        self.tun = self.factory.return_value
        self.tun.__enter__.return_value = self.tun
        self.tun.healthy.return_value = True
        self.http = stack.enter_context(patch("antigravity_system_core.SystemCore")).return_value.__enter__.return_value
        self.http.process.poll.return_value = None
        stack.enter_context(patch("antigravity_tun_rules.collect_process_paths", return_value=PROCESSES))
        self.routes = ClientRoutes(SimpleNamespace(data_dir=self.folder))
        self.routes.app_path = Mock(return_value=None)
        self.routes.entries = [dict(id="id", name="local")]
        self.routes.catalog = {"local": ["A", "B"]}
        self.system = SystemProxy(self.folder, self.routes, Mock())
        self.choice = ("local", "A")

    def test_independent_switches_and_shared_modes(self):
        self.system.enable_tun(self.choice)
        self.assertTrue(self.system.snapshot()["tun_enabled"])
        self.assertFalse(self.system.snapshot()["enabled"])
        self.win.enable.assert_not_called()
        self.assertNotIn("tun", self.system.settings_file.read_text())
        self.system.enable(choice=("local", "B"))
        self.assertEqual(self.tun.configure.call_args.args[3]["system"], ("local", "B"))
        self.system.update("system_mode", "global")
        self.assertEqual(self.http.configure.call_args.args[1]["mode"], "global")
        self.assertEqual(self.tun.configure.call_args.args[1]["mode"], "global")
        self.system.disable()
        self.assertTrue(self.system.snapshot()["tun_enabled"])
        self.system.disable_tun()
        self.factory.return_value.__exit__.assert_called_once()
        self.assertFalse(self.system.snapshot()["tun_enabled"])

    def test_conflict_before_uac_and_cancel(self):
        self.win.conflict.return_value = True
        with self.assertRaises(RuntimeError):
            self.system.enable_tun(self.choice)
        self.factory.assert_not_called()
        self.win.conflict.return_value = False
        self.factory.return_value.__enter__.side_effect = RuntimeError("cancelled")
        with self.assertRaisesRegex(RuntimeError, "cancelled"):
            self.system.enable_tun(self.choice)
        self.win.enable.assert_not_called()
        self.assertFalse(self.system.settings_file.exists())

    def test_app_change_in_tun_only_mode(self):
        self.system.enable_tun(self.choice)
        self.routes.cores["codex"] = MagicMock()
        self.routes.prefs["codex"] = self.routes.reference(("local", "B"))
        self.system.refresh()
        self.assertEqual(self.tun.configure.call_args.kwargs["tun_apps"], PROCESSES)
        self.assertEqual(self.tun.configure.call_args.args[3]["codex"], ("local", "B"))
        self.tun.healthy.return_value = False
        self.assertIn("TUN", self.system.poll())
        self.assertIsNone(self.system.tun)
        self.win.disable.assert_not_called()

    def test_rollback_tun_if_http_configuration_fails(self):
        self.system.enable_tun(self.choice)
        self.system.enable()
        self.http.configure.side_effect = RuntimeError("problem")
        with self.assertRaises(RuntimeError):
            self.system.update("system_mode", "global")
        self.assertEqual(self.tun.configure.call_args.args[1]["mode"], "rule")
        self.assertEqual(self.system.settings["mode"], "rule")
