from datetime import date
from tempfile import TemporaryDirectory
from time import monotonic, sleep
import tkinter as tk
import unittest
from unittest.mock import Mock, patch

from antigravity_domain_view import DomainView
from antigravity_domains import DomainMonitor
from antigravity_node_picker import configure_theme


class DomainViewTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.root = tk.Tk()
        self.addCleanup(self.root.destroy)
        self.root.geometry("1000x720+10000+10000")
        self.root.update()
        configure_theme(self.root)
        self.ui_errors = []
        self.root.report_callback_exception = lambda *args: self.ui_errors.append(args)
        self.send = Mock()
        names = {"codex": "Codex", "claude": "Claude"}
        with patch("antigravity_domains.lookup_cached_domains", return_value={
                "8.8.8.8": ("first.test", "second.test"), "9.9.9.9": ("unique.test",)}):
            monitor = DomainMonitor(directory, names, self.fail)
            monitor.public("codex", "8.8.8.8", 443, "child.exe", 22)
            monitor.public("codex", "9.9.9.9", 443, "worker.exe", 33)
            monitor.public("claude", "1.1.1.1", 443, "claude.exe", 44)
            monitor.connection("codex", "chat.test", 443, "专用 → 订阅 / 节点", "codex")
            monitor.connection("system", "web.test", 443, "DIRECT", None)
            monitor.flush()
            monitor.close()
        self.system = {"rules": [dict(domain="chat.test", target="codex", kind="suffix", enabled=True)]}
        with patch.object(DomainView, "geometry",
                          lambda win, g: win.tk.call("wm", "geometry", win._w, g.split("+")[0]+"+10000+10000")):
            self.view = DomainView(self.root, monitor.path, {k: {"name": v} for k, v in names.items()},
                                   self.system, self.send, True, "")
        self.drain()

    def drain(self):
        deadline = monotonic() + 3
        while self.view._future and monotonic() < deadline:
            self.root.update()
            sleep(.01)
        self.root.update()
        self.assertFalse(self.ui_errors)
        self.assertIsNone(self.view._future)

    def select(self, host):
        view = self.view
        key = next(key for key, row in view.visible.items() if row["host"] == host)
        view.tree.selection_set(key)
        self.root.update()
        self.assertFalse(self.ui_errors)
        return view.tree.item(key, "values")

    def test_review_filters_and_details(self):
        view = self.view
        self.assertEqual(len(view.rows), 5)
        self.assertEqual(view.dates[0], date.today().isoformat())
        self.assertGreater(view.tree.winfo_height(), 80)
        self.assertGreater(view.entry.winfo_width(), 60)
        self.assertLess(view.add.winfo_rootx()+view.add.winfo_width(), view.winfo_rootx()+view.winfo_width())
        values = self.select("chat.test")
        self.assertEqual(values[:6], ("Codex", "chat.test", "内核域名", "专用代理", "订阅 / 节点", "Codex"))
        self.assertTrue(view.add.instate(["disabled"]))
        self.assertIn("专用 → 订阅 / 节点", view.route.cget("text"))
        view.app.current(1)
        view.category.set("公网 TCP")
        view._filter()
        self.assertEqual(len(view.visible), 2)
        view.query.set("SECOND.TEST")
        self.assertEqual(len(view.visible), 1)
        self.assertEqual(self.select("8.8.8.8")[2], "DNS 候选 ×2")
        self.assertIn("child.exe", view.info.cget("text"))
        view.query.set("worker")
        self.assertEqual(self.select("9.9.9.9")[1:3], ("unique.test", "DNS 推测"))
        view.date.current(1)
        view._date_changed()
        self.drain()
        self.assertFalse(view.visible)
        self.assertTrue(view.add.instate(["disabled"]))

    @patch("antigravity_domain_view.messagebox.askyesno", return_value=False)
    def test_never_save_ip_or_unconfirmed_candidate(self, ask):
        view = self.view
        self.select("1.1.1.1")
        self.assertTrue(view.add.instate(["disabled"]))
        self.select("8.8.8.8")
        self.assertTrue(view.add.instate(["disabled"]))
        view.host.current(1)
        view._buttons()
        view.add.invoke()
        self.assertIn("DNS", ask.call_args.args[1])
        self.send.assert_not_called()
        ask.return_value = True
        view.add.invoke()
        self.assertEqual(self.send.call_args.args[:2], ("domain_rule", ("second.test", "codex")))
        self.assertTrue(view.add.instate(["disabled"]))
        view.finish(self.system, True, "保存失败")
        self.drain()
        self.assertIn("保存失败", view.note.get())

    @patch("antigravity_domain_view.messagebox.askyesno", return_value=True)
    def test_shared_requires_target_and_pause_clear_only_on_explicit_action(self, ask):
        view = self.view
        self.select("web.test")
        self.assertTrue(view.add.instate(["disabled"]))
        view.target.current(1)
        view._buttons()
        self.assertFalse(view.add.instate(["disabled"]))
        view.pause.invoke()
        self.assertEqual(self.send.call_args.args[:2], ("domain_enable", False))
        view.finish(self.system, False, "已暂停")
        self.drain()
        self.assertIn("恢复", view.pause.cget("text"))
        view.clear.invoke()
        self.assertEqual(self.send.call_args.args[:2], ("domain_clear", None))
        self.assertEqual(ask.call_count, 1)
