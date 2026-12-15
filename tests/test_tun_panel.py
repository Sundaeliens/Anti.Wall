"""Offscreen interaction checks. No running proxy, shell launch or registry access."""

import gc
import tkinter as tk
from unittest import TestCase
from unittest.mock import Mock

from antigravity_node_picker import configure_theme
from antigravity_system import DEFAULT_SETTINGS
from antigravity_system_panel import SystemOptions, SystemPanel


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
        panel = SystemPanel(self.root, self.choose, self.toggle_windows, self.mode, Mock(), self.toggle_tun)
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
            self.assertLessEqual(panel.options.winfo_x() + panel.options.winfo_width(), panel.winfo_width())
            panel.render(dict(self.state, enabled=True, tun_pending=True, choice=("组" * 80, "节点" * 100)),
                         True, True)
            self.root.update()
            self.assertEqual(before, (panel.winfo_reqheight(), panel.node.winfo_width()))
            panel.destroy()

    def test_options_preserve_cidr_without_persisting_tun_activation(self):
        submit = Mock()
        self.root.update()
        dialog = SystemOptions(self.root, submit, dict(self.state, tun_enabled=True, bypass=["office.test"]))
        dialog.geometry("+10000+10000")
        dialog.text.insert("end", "\n10.1.0.0/16\n   fd00::/8  ")
        dialog.save.invoke()
        command, data, _ = submit.call_args.args
        self.assertEqual(command, "system_options")
        self.assertEqual(data["bypass"], ["office.test", "10.1.0.0/16", "fd00::/8"])
        self.assertEqual(set(data), {"bypass", "domestic", "autostart", "auto_enable"})
