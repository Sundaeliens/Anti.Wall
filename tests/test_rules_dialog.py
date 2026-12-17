from pathlib import Path
import tempfile
import tkinter as tk
import unittest
from unittest.mock import Mock

from antigravity_node_picker import configure_theme
from antigravity_rules_dialog import RulesDialog, _ImportDialog, _candidates, _log_domains
from antigravity_system import validate_rules


APPS = {"codex": {"name": "Codex"}, "custom-1": {"name": "自定义应用"}}
STATES = {"codex": dict(enabled=False, choice=("示例", "示例节点 01")),
          "custom-1": dict(enabled=True, choice=("示例", "示例节点 02"))}


def log_line(target, app="Codex"):
    return f"2026-01-01 | {app} | 观察到代理连接 | 本机端口=127.0.0.1:17899 | 目标={target} | 实际代理链=测试\n"


class ParseRulesTests(unittest.TestCase):
    def test_logs_take_only_safe_domains_from_expected_records(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sample.log"
            lines = [log_line(host) for host in (
                "EXAMPLE.com:443", "127.0.0.1:1080", "[2001:db8::1]:8443", "user:pass@host.example",
                "https://foo.example/?token=secret", "foo.example?key=hidden", "foo.example/test",
                "sk-abcdefghijk.example.org", "unknown", "example.com:80", "api.test.example:8080")]
            lines += [log_line("other.example.com", "其他应用"), log_line("wrong.example").replace("观察到代理连接", "错误")]
            path.write_text("".join(lines), encoding="utf-8")
            self.assertEqual(list(_log_domains(path, "Codex")), ["api.test.example", "example.com"])
            self.assertEqual(list(_log_domains(path)), ["other.example.com", "api.test.example", "example.com"])

    def test_batch_accepts_wildcard_and_skips_duplicates(self):
        rows = ["example.com", "# list", "*.Example.com.", "*.example.com", "site.example/path",
                "https://test.net", "", "中文.example"]
        items, invalid, duplicates = _candidates(rows, [dict(domain="example.com", kind="exact")], "exact")
        self.assertEqual(items, [("example.com", "suffix"), ("xn--fiq228c.example", "exact")])
        self.assertEqual((invalid, duplicates), (2, 2))


class RulesDialogTests(unittest.TestCase):
    def setUp(self):
        try:
            self.root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(f"Tk display unavailable: {exc}")
        self.addCleanup(self.root.destroy)
        self.root.geometry("960x600+10000+10000")
        configure_theme(self.root)
        self.root.update()
        self.submit = Mock()
        self.rules = validate_rules([
            dict(domain="one.example", kind="exact", target="codex"),
            dict(domain="two.example", kind="suffix", target="custom-1"),
            dict(domain="three.example", kind="exact", target="codex")], APPS)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.log = Path(temp.name) / "test.log"

    def create(self, client=None):
        dialog = RulesDialog(self.root, self.submit, APPS, STATES, self.rules, self.log, client)
        self.root.update()
        return dialog

    def switch_scope(self, dialog, client):
        dialog.scope.current(dialog.scopes.index(client))
        dialog.scope.event_generate("<<ComboboxSelected>>")
        self.root.update()

    def test_scope_switch_preserves_draft_and_only_changes_current_app_rules(self):
        d = self.create()
        self.assertEqual(d.scope.get(), "全部规则")
        self.assertIn("TUN", d.notice["text"])
        self.assertFalse(d.bulk[0].winfo_ismapped())
        d.tree.selection_set("0")
        self.root.update()
        d.domain.set("edited.example")
        self.switch_scope(d, "custom-1")
        self.assertEqual(d.visible, [1])
        self.assertTrue(d.target.instate(["disabled"]))
        self.assertTrue(d.bulk[0].winfo_ismapped())
        d.bulk[0].invoke()
        d.domain.set("new.example")
        self.switch_scope(d, "codex")
        self.assertEqual(d.visible, [0, 2])
        self.assertEqual(d._rule_options()["target"], "codex")
        self.switch_scope(d, None)
        self.assertTrue(d.target.instate(["readonly", "!disabled"]))
        self.assertFalse(d.bulk[0].winfo_ismapped())
        self.assertEqual(d.visible, [0, 1, 2, 3])
        self.assertEqual(d.rules[0]["domain"], "edited.example")
        self.assertEqual(d.rules[-1]["target"], "custom-1")
        self.assertEqual([r["enabled"] for r in d.rules], [True, False, True, True])
        self.submit.assert_not_called()
        d.save.invoke()
        self.assertTrue(d.scope.instate(["disabled"]))
        self.assertEqual(self.submit.call_args.args[1], d.rules)

    def test_app_entry_invalid_draft_blocks_switch_then_log_uses_new_scope(self):
        d = self.create("codex")
        self.assertEqual(d.scope.get(), "Codex")
        d.domain.set("invalid")
        self.switch_scope(d, "custom-1")
        self.assertEqual(d.scope.get(), "Codex")
        self.assertEqual(d.domain.get(), "invalid")
        self.assertEqual(d.visible, [0, 2])
        self.assertIn("有效域名", d.notice["text"])
        d.domain.set("")
        self.switch_scope(d, "custom-1")
        self.log.write_text(log_line("a.example:443") + log_line("b.example:443", "自定义应用"),
                            encoding="utf-8")
        modal = _ImportDialog(d, True)
        self.root.update()
        self.assertEqual(modal.items, [("b.example", "exact")])
        modal._all(True)
        modal.add.invoke()
        self.assertEqual(d.rules[-1]["target"], "custom-1")
        self.switch_scope(d, None)
        self.assertEqual(len(d.visible), 4)

    def test_app_scope_updates_order_and_flags_without_discarding_other_apps(self):
        d = self.create("codex")
        self.assertTrue(d.target.instate(["disabled"]))
        self.assertEqual(d.visible, [0, 2])
        self.assertIn("示例节点 01", d.node["text"])
        d.tree.selection_set("2")
        self.root.update()
        d.actions[0].invoke()
        self.root.update()
        d.domain.set("*.Moved.example")
        for button in d.options.values():
            button.invoke()
        d.save.invoke()
        self.submit.assert_called_once_with("save_rules", [
            {"domain": "moved.example", "kind": "suffix", "target": "codex", "enabled": False,
             "global": True, "follow_off": False, "fail_closed": False}, self.rules[1], self.rules[0]],
            "正在保存规则…")
        self.assertTrue(d.pending)
        self.assertEqual(self.rules[0]["domain"], "one.example")
        self.assertEqual(self.rules[2]["domain"], "three.example")

    def test_search_and_remove_then_retry_save(self):
        d = self.create()
        d.search.set("自定义")
        self.assertEqual(d.visible, [1])
        d.tree.selection_set("1")
        self.root.update()
        self.assertIn("示例节点 02", d.node["text"])
        d.actions[-1].invoke()
        self.assertEqual(len(d.visible), 0)
        d.search.set("")
        d.save.invoke()
        d.save.invoke()
        self.assertEqual(self.submit.call_count, 1)
        d._close()
        self.assertTrue(d.winfo_exists())
        d.failed("模拟保存失败")
        self.assertIn("模拟保存失败", d.notice["text"])
        d.save.invoke()
        self.assertEqual(self.submit.call_count, 2)
        self.assertEqual(self.submit.call_args.args[1], [self.rules[0], self.rules[2]])

    def test_duplicate_conflict_and_overlap_at_other_target(self):
        d = self.create("codex")
        d.domain.set("*.TWO.example")
        d.save.invoke()
        self.submit.assert_not_called()
        self.assertIn("自定义应用", d.notice["text"])
        d.domain.set("api.two.example")
        d.apply.invoke()
        self.assertIn("覆盖", d.notice["text"])
        self.assertEqual(d.rules[-1]["target"], "codex")
        self.assertTrue(d.rules[-1]["follow_off"])
        self.assertTrue(d.rules[-1]["fail_closed"])
        self.assertFalse(d.rules[-1]["global"])

    def test_enable_all_only_affects_this_app_even_if_search_hides_rows(self):
        d = self.create("codex")
        d.tree.selection_set("0")
        self.root.update()
        d.search.set("one.example")
        for button, expected in zip(d.bulk, (False, True)):
            button.invoke()
            self.assertEqual([r["enabled"] for r in d.rules], [expected, True, expected])
            self.assertEqual(d.flags["enabled"].get(), expected)
        d.bulk[0].invoke()
        d.save.invoke()
        self.assertEqual([r["enabled"] for r in self.submit.call_args.args[1]], [False, True, False])

    def test_shared_login_warning_and_manual_priority_override(self):
        self.rules[0]["target"] = "direct"
        d = self.create()
        d.target.current(d.targets.index("codex"))
        d.domain.set("accounts.google.com")
        self.assertIn("多个服务", d.notice["text"])
        d.apply.invoke()
        self.assertIn("多个服务", d.notice["text"])
        self.assertEqual(d.rules[0]["domain"], "accounts.google.com")
        d.tree.selection_set("0")
        self.root.update()
        d.actions[1].invoke()
        d.save.invoke()
        self.assertEqual(self.submit.call_args.args[1][1]["domain"], "accounts.google.com")

    def test_batch_import_appends_before_ordinary_rules_and_keeps_edits(self):
        self.rules[-1]["target"] = "system"
        d = self.create()
        d.tree.selection_set("2")
        self.root.update()
        d.target.current(d.targets.index("codex"))
        modal = _ImportDialog(d, False)
        modal.input.insert("1.0", "oauth2.googleapis.com\n*.another.example")
        self.root.update()
        modal._preview()
        self.assertIn("共用", modal.info["text"])
        modal.add.invoke()
        self.assertIn("多个服务", d.notice["text"])
        self.assertEqual(d.edit, 4)
        self.assertEqual([r["domain"] for r in d.rules[2:]], ["oauth2.googleapis.com", "another.example", "three.example"])

    def test_batch_preview_stale_selection_and_unified_target(self):
        d = self.create()
        d.target.current(d.targets.index("direct"))
        d._target_changed()
        self.assertTrue(d.options["follow_off"].instate(["disabled"]))
        modal = _ImportDialog(d, False)
        modal.input.insert("1.0", "*.new.example\ninvalid")
        self.root.update()
        modal._preview()
        self.assertEqual(modal.checked, {0})
        modal.input.insert("end", "\nsecond.example")
        self.root.update()
        self.assertTrue(modal.add.instate(["disabled"]))
        modal._preview()
        modal.add.invoke()
        self.assertEqual([r["target"] for r in d.rules[-2:]], ["direct", "direct"])
        self.assertEqual([r["kind"] for r in d.rules[-2:]], ["suffix", "exact"])
        self.assertEqual(d.grab_current(), d)
        self.submit.assert_not_called()

    def test_log_import_is_opt_in_and_client_filter_is_optional(self):
        d = self.create("codex")
        self.log.write_text(log_line("abc.example:443") + log_line("other.example:443", "系统代理"),
                            encoding="utf-8")
        modal = _ImportDialog(d, True)
        self.root.update()
        self.assertEqual(modal.items, [("abc.example", "exact")])
        self.assertTrue(modal.add.instate(["disabled"]))
        modal.only_app.set(False)
        modal._preview()
        self.root.update()
        self.assertEqual(len(modal.items), 2)
        x, y, w, h = modal.tree.bbox("0", "域名")
        modal.tree.event_generate("<Button-1>", x=x + 1, y=y + h // 2)
        self.root.update()
        modal.add.invoke()
        self.assertEqual(len(d.rules), 4)
        self.assertEqual(d.rules[-1]["domain"], "other.example")
        self.assertEqual(d.rules[-1]["target"], "codex")
