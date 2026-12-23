"""Exercise the controller with real temporary preferences and no Windows writes."""

import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, call, patch

import antigravity_system as system
from antigravity_routes import ClientRoutes


def rule(domain="example.com", **fields):
    return dict({"domain": domain, "kind": "suffix", "target": "codex"}, **fields)


class RuleValidationTests(unittest.TestCase):
    def test_idna_normalization_duplicate_detection_and_safe_defaults(self):
        items = [rule("测试.Example."), rule("测试.example", kind="exact", target="direct")]
        result = system.validate_rules(items, {"codex"})
        self.assertEqual(result[0]["domain"], "xn--0zwm56d.example")
        self.assertEqual(result[0]["domain"], result[1]["domain"])
        self.assertTrue(result[0]["enabled"] and result[0]["follow_off"] and result[0]["fail_closed"])
        self.assertFalse(result[0]["global"])
        with self.assertRaises(ValueError):
            system.validate_rules(items + [rule("XN--0ZWM56D.example")], {"codex"})

    def test_invalid_domain_action_and_flags(self):
        for item in [rule("example"), rule("*.example.org"), rule("1.2.3.4"),
                     rule("https://example.com/path"), rule("example.org:81"),
                     rule("example.org,REJECT"), rule("a.-bad"), rule("a..b"),
                     rule(target="missing"), rule(enabled="false"), rule(kind="regex")]:
            with self.subTest(item=item), self.assertRaises(ValueError):
                system.validate_rules([item], {"codex"})
        for item in [{"bypass": "a.example"}, {"bypass": ["*"]}, {"mode": "unknown"},
                     {"auto_enable": 1}, {"domestic": "0"}, {"choice": {"node": "abc"}}]:
            with self.subTest(item=item), self.assertRaises(ValueError):
                system.validate_settings(item)

    def test_lan_exceptions_include_subdomains_and_ipv6(self):
        data = system.validate_settings({"bypass": ["*.Corp.test", "corp.test", "10.0.0.1", "fd00::1"]})
        self.assertEqual(data["bypass"], ["corp.test", "10.0.0.1", "fd00::1"])
        self.assertEqual(list(system._exceptions(data)), ["corp.test", "*.corp.test", "10.0.0.1", "[fd00::1]"])


class SystemControllerTests(unittest.TestCase):
    choice = ("组 A", "节点一")

    def _mock(self, name):
        handle = patch(name)
        self.addCleanup(handle.stop)
        return handle.start()

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name)
        self.win = self._mock("antigravity_system.WinProxy").return_value
        self.win.conflict.return_value = False
        self.win.recover.return_value = False
        self.win.owns.return_value = self.win.disable.return_value = True
        self._mock("antigravity_system.autostart_enabled").return_value = False
        self.autostart = self._mock("antigravity_system.set_autostart")
        self.factory = self._mock("antigravity_system_core.SystemCore")
        self.core = self.factory.return_value
        self.core.__enter__.return_value = self.core
        self.core.process.poll.return_value = None
        self.routes = ClientRoutes(SimpleNamespace(data_dir=self.path))
        self.routes.app_path = Mock(return_value=None)
        self.routes.entries = [{"name": "组 A", "id": "abc"}]
        self.routes.catalog = {"组 A": ["节点一", "节点二"]}
        self.routes.prefs = {"codex": self.routes.reference(("组 A", "节点二"))}
        self.journal = Mock()
        self.proxy = system.SystemProxy(self.path, self.routes, self.journal)

    def test_recover_then_load_defaults_and_no_automatic_activation(self):
        self.win.recover.return_value = True
        self.proxy.recover()
        self.win.recover.assert_called_once()
        self.journal.event.assert_called_once()
        self.proxy.load()
        self.assertFalse(self.proxy.snapshot()["enabled"])
        self.factory.assert_not_called()
        self.win.enable.assert_not_called()
        self.autostart.assert_not_called()
        self.assertEqual(list(self.path.iterdir()), [])

    def test_selected_subscription_id_survives_rename_and_not_missing_node(self):
        self.proxy.update("system_apply", self.choice)
        stored = json.loads(self.proxy.settings_file.read_text(encoding="utf-8"))
        self.assertEqual(stored["choice"], {"subscription": "abc", "node": "节点一"})
        self.routes.entries[0]["name"] = "新组"
        self.routes.catalog = {"新组": ["节点一", "节点二"]}
        self.proxy.load()
        self.assertEqual(self.proxy.snapshot()["choice"], ("新组", "节点一"))
        self.routes.catalog = {"新组": ["节点二"]}
        with self.assertRaises(ValueError):
            self.proxy.enable()
        self.factory.assert_not_called()
        self.win.enable.assert_not_called()

    def test_live_rule_follow_behavior_preserves_app_selection(self):
        self.proxy.update("save_rules", [
            rule(), rule("second.example", follow_off=False),
            rule("third.example", enabled=False), rule("last.example", target="reject")])
        self.proxy.enable(choice=self.choice)
        _, _, active, choices = self.core.configure.call_args.args
        self.assertEqual([r["domain"] for r in active], ["example.com", "last.example"])
        self.assertEqual(choices["codex"], ("组 A", "节点二"))
        self.assertEqual(choices["system"], self.choice)
        client_core = self.routes.cores["codex"] = MagicMock()
        self.routes.prefs["codex"] = self.routes.reference(self.choice)
        self.assertFalse(self.proxy.refresh())
        _, _, active, choices = self.core.configure.call_args.args
        self.assertEqual([r["domain"] for r in active], ["example.com", "second.example", "last.example"])
        self.assertEqual(choices["codex"], self.choice)
        self.proxy.update("system_mode", "global")
        self.proxy.update("system_mode", "direct")
        self.assertEqual(self.routes.states()["codex"]["choice"], self.choice)
        self.assertIs(self.routes.cores["codex"], client_core)
        client_core.__exit__.assert_not_called()
        self.win.enable.assert_called_once()

    def test_system_skips_unavailable_process_and_refreshes_enabled_apps(self):
        exe = Path(r"C:\Test\Codex.exe")
        self.routes.cores.update(codex=Mock(), claude=Mock())
        self.routes.app_path.side_effect = lambda client: exe if client == "codex" else None
        with patch("antigravity_tun_rules.guard_targets", return_value=(exe,)):
            self.proxy.enable(choice=self.choice)
            self.assertEqual(self.core.configure.call_args.kwargs["system_apps"], {"codex": [str(exe)]})
            warnings = [c for c in self.journal.event.call_args_list if c.args[0] == "claude"]
            self.assertEqual(len(warnings), 1)
            self.assertIn("进程分流", warnings[0].args[1])
            self.assertEqual(warnings[0].kwargs["port"], system.SYSTEM_PORT)
            self.routes.cores.clear()
            self.assertFalse(self.proxy.refresh())
            self.assertEqual(self.core.configure.call_args.kwargs["system_apps"], {})
            self.win.disable.assert_not_called()

    def test_direct_needs_no_node_but_global_requires_one(self):
        self.proxy.update("system_mode", "direct")
        self.proxy.enable()
        with self.assertRaises(ValueError):
            self.proxy.update("system_mode", "global")
        self.assertEqual(self.proxy.snapshot()["mode"], "direct")
        self.assertTrue(self.proxy.snapshot()["enabled"])

    def test_auto_enable_respects_existing_proxy_until_confirmed(self):
        self.proxy.update("system_apply", self.choice)
        self.proxy.update("system_options", dict(auto_enable=True, bypass=[], domestic=True))
        self.win.conflict.return_value = True
        with self.assertRaises(system.ProxyConflict):
            self.proxy.load()
        self.factory.assert_not_called()
        self.win.enable.assert_not_called()
        self.proxy.enable(takeover=True)
        self.win.enable.assert_called_once_with(system.SYSTEM_PORT, [], takeover=True)
        self.assertTrue(self.proxy.snapshot()["enabled"])
        self.proxy.disable()
        self.win.disable.assert_called_once()
        self.core.__exit__.assert_called_once()

    def test_bad_config_is_preserved_and_not_silently_overwritten(self):
        self.proxy.rules_file.write_text("{", encoding="utf-8")
        with self.assertRaises(ValueError):
            self.proxy.load()
        with self.assertRaises(ValueError):
            self.proxy.update("save_rules", [])
        self.assertEqual(self.proxy.rules_file.read_text(encoding="utf-8"), "{")
        self.win.enable.assert_not_called()

    def test_adapter_loss_closes_listener_even_if_windows_cannot_be_restored(self):
        self.proxy.update("system_apply", self.choice)
        self.proxy.enable()
        self.win.disable.side_effect = OSError()
        with self.assertRaises(OSError):
            self.proxy.disable(stop_on_error=True)
        self.core.__exit__.assert_called_once()
        self.assertFalse(self.proxy.snapshot()["enabled"])
        self.assertIn("Windows", self.proxy.error)
        self.win.recover.assert_not_called()

    def test_failed_initial_configuration_does_not_change_windows(self):
        self.core.configure.side_effect = RuntimeError("invalid core config")
        with self.assertRaises(RuntimeError):
            self.proxy.enable(choice=self.choice)
        self.win.enable.assert_not_called()
        self.core.__exit__.assert_called_once()
        self.assertFalse(self.proxy.snapshot()["enabled"])

    def test_initial_choice_save_failure_restores_settings_and_closes_core(self):
        with patch.object(system, "_save", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.proxy.enable(choice=self.choice)
        self.win.disable.assert_called_once()
        self.core.__exit__.assert_called_once()
        self.assertFalse(self.proxy.snapshot()["enabled"])
        self.assertIsNone(self.proxy.snapshot()["choice"])

    def test_live_options_save_failure_rolls_back_startup_bypass_and_core(self):
        self.proxy.enable(choice=self.choice)
        previous = self.proxy.snapshot()
        self.win.enable.reset_mock()
        with patch.object(system, "_save", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.proxy.update("system_options", dict(bypass=["corp.test"], domestic=False,
                                                         auto_enable=True, autostart=True))
        self.assertEqual(self.autostart.call_args_list, [call(True), call(False)])
        self.assertEqual(self.win.enable.call_args_list,
                         [call(system.SYSTEM_PORT, ["corp.test", "*.corp.test"]), call(system.SYSTEM_PORT, [])])
        self.assertEqual(self.core.configure.call_args.args[1], self.proxy.settings)
        self.assertEqual(self.proxy.snapshot(), previous)

    def test_failed_rule_write_restores_previous_active_rules(self):
        self.proxy.enable(choice=self.choice)
        with patch.object(system, "_save", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.proxy.update("save_rules", [rule()])
        self.assertEqual(self.core.configure.call_args.args[2], [])
        self.assertEqual(self.proxy.rules, [])

    def test_refresh_fault_disables_listener(self):
        self.proxy.enable(choice=self.choice)
        self.core.configure.side_effect = RuntimeError("sync failed")
        self.assertIn("sync failed", self.proxy.refresh())
        self.win.disable.assert_called_once()
        self.assertFalse(self.proxy.snapshot()["enabled"])

    def test_poll_handles_dead_core(self):
        self.proxy.enable(choice=self.choice)
        self.core.process.poll.return_value = 1
        self.assertTrue(self.proxy.poll())
        self.win.disable.assert_called_once()
        self.core.__exit__.assert_called_once()
        self.assertFalse(self.proxy.snapshot()["enabled"])

    def test_poll_relinquishes_listener_after_external_change(self):
        self.proxy.enable(choice=self.choice)
        self.win.owns.return_value = self.win.disable.return_value = False
        self.assertIn("外部", self.proxy.poll())
        self.core.__exit__.assert_called_once()
        self.assertFalse(self.proxy.snapshot()["enabled"])
        self.win.enable.assert_called_once()


if __name__ == "__main__":
    unittest.main()
