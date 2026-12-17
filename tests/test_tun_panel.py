"""Offscreen interaction checks. No running proxy, shell launch or registry access."""

import gc
import tkinter as tk
from unittest import TestCase
from unittest.mock import Mock, patch

from antigravity_node_picker import Picker, SettingsDialog, configure_theme
from antigravity_system import DEFAULT_SETTINGS
from antigravity_system_panel import SystemPanel


class TunPanelTests(TestCase):
    @classmethod
    def tearDownClass(cls):
        # Tcl resources must be released on the UI thread before socket tests.
        gc.collect()

    def setUp(self):
        try:
            self.root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(f"Tk display unavailable: {exc}")
        self.addCleanup(self.root.destroy)
        self.root.geometry("960x120+10000+10000")
        self.original_scale = self.root.tk.call("tk", "scaling")
        self.addCleanup(self.root.tk.call, "tk", "scaling", self.original_scale)
        configure_theme(self.root)
        self.toggle_windows, self.toggle_tun = Mock(), Mock()
        self.choose, self.mode = Mock(), Mock()
        self.state = dict(DEFAULT_SETTINGS, enabled=False, autostart=False, choice=("示例订阅", "示例节点01"))

    def panel(self):
        panel = SystemPanel(self.root, self.choose, self.toggle_windows, self.mode, self.toggle_tun)
        panel.pack(fill="x")
        panel.render(self.state, True, False)
        self.root.update()
        return panel

    def test_independent_switches_and_shared_mode_and_choice(self):
        panel = self.panel()
        panel.tun_switch.event_generate("<Button-1>")
        self.toggle_tun.assert_called_once_with()
        self.toggle_windows.assert_not_called()
        self.assertEqual(panel.tun_state_label["text"], "已关闭")
        panel.render(dict(self.state, tun_enabled=True), True, True)
        self.assertIn("已关闭", panel.state_label["text"])
        self.assertEqual(panel.tun_state_label["text"], "已开启")
        panel.switch.event_generate("<Button-1>")
        self.toggle_windows.assert_called_once_with()
        self.toggle_tun.assert_called_once_with()
        panel.render(dict(self.state, enabled=True, tun_enabled=True), True, False)
        self.assertIn("已开启", panel.state_label["text"])
        self.assertEqual(panel.tun_state_label["text"], "已开启")
        panel.pick.invoke()
        panel.modes["global"].invoke()
        self.choose.assert_called_once_with()
        self.mode.assert_called_once_with("global")
        self.assertEqual(panel.group["text"], "示例订阅")
        self.assertEqual(panel.node["text"], "示例节点01")

    def test_pending_and_disabled_controls_ignore_clicks(self):
        panel = self.panel()
        for enabled, title in ((True, "正在关闭"), (False, "正在开启")):
            panel.render(dict(self.state, tun_pending=True, tun_enabled=enabled), True, False)
            self.assertEqual(panel.tun_state_label["text"], title)
            panel.tun_switch.event_generate("<Button-1>")
        panel.render(self.state, False, False)
        panel.tun_switch.event_generate("<Button-1>")
        panel.switch.event_generate("<Button-1>")
        panel.render(dict(self.state, error="invalid"), True, False)
        panel.tun_switch.event_generate("<Button-1>")
        self.toggle_tun.assert_not_called()
        self.toggle_windows.assert_not_called()
        panel.render(self.state, True, False)
        panel.tun_switch.event_generate("<Button-1>")
        self.toggle_tun.assert_called_once_with()

    def test_layout_is_stable_at_common_windows_scales(self):
        for scale in (1.33, 1.67, 2.0):
            self.root.tk.call("tk", "scaling", scale)
            panel = self.panel()
            before = panel.winfo_reqheight(), panel.node.winfo_width()
            self.assertGreater(before[1], 130)
            last = panel.modes["direct"]
            self.assertLessEqual(last.winfo_x() + last.winfo_width(), panel.winfo_width())
            panel.render(dict(self.state, enabled=True, tun_pending=True, choice=("组" * 80, "节点" * 100)),
                         True, True)
            self.root.update()
            self.assertEqual(before, (panel.winfo_reqheight(), panel.node.winfo_width()))
            panel.destroy()

    def settings(self, **state):
        p = Picker.__new__(Picker)
        p.root, p.dialog = self.root, None
        p.busy = p.closing = False
        p.system = dict(self.state, **state)
        p.send, p.controls, p.refresh_nodes = Mock(), Mock(), Mock()
        p.status = tk.StringVar(self.root)
        p.client, p.candidates, p.pending_enable = "codex", {}, None
        self.root.update()
        with patch("antigravity_node_picker.stored_app_paths", return_value={}), \
                patch("antigravity_node_picker.default_app_path", return_value=None), \
                patch("antigravity_service_panel.ServicePanel._refresh"):
            p.edit_application("codex")
        self.assertIsInstance(p.dialog, SettingsDialog)
        p.dialog.geometry("+10000+10000")
        self.root.update()
        return p

    def test_options_preserve_cidr_and_unsaved_paths(self):
        p = self.settings(tun_enabled=True, bypass=["office.test"])
        dialog = p.dialog
        self.assertEqual(dialog.save_button["text"], "保存路径")
        self.assertTrue(dialog.service_panel.tun_active)
        dialog.paths["codex"].set("codex.exe")
        dialog.tabs.select(dialog.options)
        self.root.update()
        self.assertEqual(dialog.save_button["text"], "保存选项")
        dialog.options.text.insert("end", "\n10.1.0.0/16\n   fd00::/8  ")
        dialog.save_button.invoke()
        command, data, _ = p.send.call_args.args
        self.assertEqual(command, "system_options")
        self.assertEqual(data["bypass"], ["office.test", "10.1.0.0/16", "fd00::/8"])
        self.assertEqual(set(data), {"bypass", "domestic", "autostart", "auto_enable"})
        self.assertFalse(dialog.dismiss())
        p.handle(("system_snapshot", p.system, "完成", True))
        self.assertTrue(dialog.winfo_exists())
        dialog.tabs.select(0)
        self.root.update()
        self.assertEqual(dialog.paths["codex"].get(), "codex.exe")
        with patch("antigravity_node_picker.messagebox.askyesno", return_value=False) as ask:
            self.assertFalse(dialog.dismiss())
            ask.assert_called_once()
        with patch("antigravity_node_picker.save_app_paths") as write:
            dialog.save_button.invoke()
            self.assertEqual(write.call_args.args[0]["codex"], "codex.exe")
        self.assertEqual(p.send.call_args.args[0], "refresh_paths")
        p.handle(("apps_changed", {"codex": {}}, {}, None, "完成"))
        self.assertTrue(dialog.dismiss())

    def test_failed_save_allows_retry_and_retains_edits(self):
        p = self.settings()
        dialog = p.dialog
        dialog.tabs.select(dialog.options)
        dialog.options.text.insert("end", "bad")
        dialog.save()
        p.handle(("failed", "system_options", "无效网段"))
        self.assertEqual(dialog.notice.get(), "无效网段")
        self.assertFalse(dialog.save_button.instate(["disabled"]))
        self.assertEqual(dialog.options.values()["bypass"], ["bad"])
        dialog.options.text.delete("1.0", "end")
        dialog.options.text.insert("end", "office.test")
        dialog.save()
        dialog.options.flags["autostart"].set(True)
        p.handle(("system_snapshot", p.system, "完成", True))
        with patch("antigravity_node_picker.messagebox.askyesno", return_value=True) as ask:
            self.assertTrue(dialog.dismiss())
            ask.assert_called_once()
