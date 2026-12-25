import sys
import stat
import tkinter as tk
import unittest
from pathlib import Path
from queue import Queue
from tkinter import ttk
from unittest.mock import patch

from antigravity_app_list import AppEditor, AppList, _icon_pixels
from antigravity_clients import default_client_path
from antigravity_connection_watch import ConnectionInfo, RouteAlert
from antigravity_node_picker import Picker


@unittest.skipUnless(sys.platform == "win32", "Windows Store application aliases")
class InstalledAppIconTests(unittest.TestCase):
    def test_store_execution_aliases_supply_real_icon_pixels(self):
        aliases = [default_client_path(client) for client in ("claude", "codex")]
        aliases = [path for path in aliases if path and path.is_file()
                   and path.lstat().st_reparse_tag == stat.IO_REPARSE_TAG_APPEXECLINK]
        if not aliases:
            self.skipTest("No Claude or Codex Windows Store alias installed")
        for path in aliases:
            with self.subTest(path=path):
                data = _icon_pixels(path, 22)
                self.assertIsNotNone(data)
                pixels = data.split(b"\n", 3)[3]
                self.assertEqual(len(pixels), 22 * 22 * 3)
                self.assertGreater(len(set(pixels)), 1)


class AppListUiTests(unittest.TestCase):
    def setUp(self):
        try:
            self.root = tk.Tk()
        except tk.TclError as error:
            self.skipTest(f"Tk display unavailable: {error}")
        self.root.geometry("920x320+10000+10000")
        self.addCleanup(self.root.destroy)

    def test_routes_are_independent_and_refresh_retains_scrolled_rows(self):
        calls = []
        listing = AppList(self.root, *[lambda key, op=op: calls.append((op, key))
                                       for op in ("select", "toggle", "launch", "edit", "remove")])
        listing.pack(fill="x")
        apps = {f"app-{n}": {"name": f"应用 {n}", "port": 18000 + n} for n in range(10)}
        states = {"app-7": {"enabled": True, "choice": ("group", "node")}}
        listing.render(apps, states, "app-1")
        self.root.update()
        row = listing.rows["app-7"]
        self.assertIn("等待", row.status["text"])
        sample = ConnectionInfo(("group", "node"), connected=True, last_connected=100)
        listing.render(apps, states, "app-7", observed={"app-7": sample})
        self.root.update()
        self.assertIn("已连接", row.status["text"])
        self.assertGreater(listing.canvas.yview()[0], 0)
        view = listing.canvas.yview()
        for alert in (RouteAlert("Clash :7897"), RouteAlert("其他代理 + 公网"), RouteAlert("Anti.Wall :17896"),
                      RouteAlert("发现公网 TCP"), RouteAlert("公网 TCP·TUN 待核", True)):
            listing.render(apps, states, "app-7", observed={"app-7": sample._replace(alert=alert)})
            self.assertIn(alert.text, row.status["text"])
            self.assertEqual(row.status["fg"], "#9b5312" if alert.check_only else "#b42318")
        self.assertIs(listing.rows["app-7"], row)
        self.assertEqual(listing.canvas.yview(), view)
        self.assertEqual(row.node["text"], "【group】node")
        row.toggle_proxy(None)
        row.launch.invoke()
        self.assertEqual(calls, [("toggle", "app-7"), ("launch", "app-7")])
        self.assertFalse(listing.rows["app-1"].launch.instate(("!disabled",)))
        listing.render({}, {}, None)
        self.assertFalse(row.winfo_exists())

    def test_applied_node_tracks_changed_subscription_even_when_node_name_is_unchanged(self):
        listing = AppList(self.root, *([self.fail] * 5))
        listing.pack(fill="x")
        apps = {"codex": {"name": "Codex"}, "editor": {"name": "编辑器"}}
        states = {"codex": {"enabled": True}, "editor": {"enabled": False, "choice": ("订阅甲", "日本02")}}
        for group in ("订阅甲", "订阅乙", "新名称"):
            states["codex"]["choice"] = (group, "日本02")
            listing.render(apps, states, "codex")
            self.root.update()
            self.assertEqual(listing.rows["codex"].node["text"], f"【{group}】日本02")
            self.assertEqual(listing.rows["editor"].node["text"], "【订阅甲】日本02")
        states["codex"]["choice"] = None
        listing.render(apps, states, "codex")
        self.assertEqual(listing.rows["codex"].node["text"], "未选节点")

    @patch("antigravity_app_list.messagebox.showinfo")
    def test_long_names_share_the_column_and_details_keep_both_full_names(self, show):
        listing = AppList(self.root, *([self.fail] * 5))
        listing.pack(fill="x")
        choice = ("订阅" * 24, "日本02" * 16)
        listing.render({"editor": {"name": "编辑器"}}, {"editor": {"choice": choice}}, "editor")
        self.root.update()
        row = listing.rows["editor"]
        text = row.node["text"]
        self.assertRegex(text, r"^【订阅.*…】日本.*…$")
        self.assertLessEqual(listing.node_font.measure(text), row.node.winfo_width() - 2 * int(row.node["padx"]))
        row.details.invoke()
        self.assertIn(f"【{choice[0]}】{choice[1]}", show.call_args.args[1])

    @patch("antigravity_app_list.messagebox.showinfo")
    def test_status_clicks_select_only_and_both_lists_keep_their_highlight(self, show):
        with patch("antigravity_node_picker.Thread"), patch.object(Picker, "_ensure_tray"), \
                patch.object(self.root, "after"):
            picker = Picker(self.root, (None, None))
        picker.busy = False
        picker.catalog = {"A": ["one", "two"]}
        picker.states["codex"].update(enabled=True, choice=("A", "one"))
        picker.refresh_nodes()
        self.root.update()
        rows = picker.app_list.rows
        codex, other = rows["codex"], rows["antigravity"]
        for row, x in ((codex, codex.status.winfo_width() - 3), (other, 10), (codex, 10)):
            row.status.event_generate("<Button-1>", x=x, y=8)
            self.root.update()
            self.assertEqual(picker.client, row.app_id)
            self.assertNotIn("›", row.status["text"])
            self.assertNotEqual(row.accent["background"], row["background"])
            self.assertNotEqual(codex["background"], other["background"])
            show.assert_not_called()

        picker.tree.selection_set(picker.rows[("A", "two")])
        self.root.update()
        self.assertEqual(picker.node_marks, {("A", "one"): "使用中", ("A", "two"): "待应用"})
        self.assertEqual(picker.states["codex"]["choice"], ("A", "one"))
        self.assertEqual(codex.node["text"], "【A】one")
        self.assertTrue(picker.commands.empty())
        style = ttk.Style(self.root)
        for focus in ("focus", "!focus"):
            for prop in ("background", "foreground"):
                self.assertEqual(style.lookup(picker.tree["style"], prop, ("selected", focus)),
                                 style.lookup("Primary.TButton", prop))
        self.assertEqual(codex.details.winfo_width(), codex.details.winfo_reqwidth())
        codex.details.invoke()
        show.assert_called_once()
        self.assertIn("Codex", show.call_args.args[0])
        self.assertIn("【A】one", show.call_args.args[1])

    @patch("antigravity_app_list.messagebox.showinfo")
    def test_status_priority_and_details_follow_the_active_choice(self, show):
        listing = AppList(self.root, *([self.fail] * 5))
        listing.pack(fill="x")
        apps = {"editor": {"name": "编辑器", "port": 18005}}
        states = {"editor": {"enabled": True, "choice": ("A", "node")}}
        sample = ConnectionInfo(("A", "node"), last_connected=100)

        def render(info, label):
            listing.render(apps, states, "editor", observed={"editor": info})
            self.root.update()
            self.assertIn(label, listing.rows["editor"].status["text"])

        render(sample, "空闲")
        button = listing.rows["editor"].details
        button.invoke()
        show.assert_called_once()
        details = show.call_args.args[1]
        self.assertIn("127.0.0.1:18005", details)
        self.assertIn("【A】node", details)
        self.assertIn("最近观察到专用连接", details)
        render(sample._replace(sampling_failed=True), "采样失败")
        recovery = sample._replace(connected=True, recovery="等待窗口就绪")
        render(recovery, "接回中")
        render(recovery._replace(alert=RouteAlert("发现公网 TCP")), "发现公网 TCP")
        button.invoke()
        self.assertIn("等待窗口就绪", show.call_args.args[1])
        states["editor"]["choice"] = ("B", "node")
        render(sample, "等待连接")
        button.invoke()
        self.assertIn("【B】node", show.call_args.args[1])
        self.assertNotIn("最近观察到专用连接", show.call_args.args[1])
        states["editor"]["enabled"] = False
        render(sample, "未开启")

    def test_editor_preserves_user_name_mode_and_values_after_failed_save(self):
        with patch("antigravity_app_list._ProgramScan") as scan_class:
            scan_class.return_value.results = Queue()
            apps = [("Example", sys.executable)]
            scan_class.return_value.results.put(apps)
            calls = []
            editor = AppEditor(self.root, {"name": "自定义", "path": "", "launch_mode": "chromium"},
                               lambda *values: calls.append(values))
            editor.after_cancel(editor.timer)
            editor.read_scan()
            editor.installed.current(0)
            editor.choose_installed()
            self.assertEqual(editor.name.get(), "自定义")
            editor.submit()
            self.assertEqual(calls, [("自定义", sys.executable, "chromium")])
            self.assertTrue(editor.pending)
            editor.failed("此程序已添加。")
            self.assertFalse(editor.pending)
            self.assertEqual(editor.path.get(), str(Path(sys.executable)))
            self.assertEqual(editor.hint.get(), "此程序已添加。")
            editor.close()
            scan_class.return_value.close.assert_called_once()
