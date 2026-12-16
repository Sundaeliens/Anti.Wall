"""Offscreen TUN settings checks. The service backend and dialogs are mocked."""

import gc
import threading
import time
import tkinter as tk
import unittest
from unittest.mock import Mock, patch

from antigravity_node_picker import configure_theme
from antigravity_service_panel import ServicePanel


ABSENT = dict(installed=False, ready=False, enabled=False, version="", message="尚未安装服务")
RUNNING = dict(installed=True, ready=True, enabled=True, version="1.1.0", message="服务已就绪")


class ServicePanelTests(unittest.TestCase):
    @classmethod
    def tearDownClass(cls):
        gc.collect()

    def setUp(self):
        # Prior offscreen windows can still own Tcl image/variable cycles.
        # Collect them on the Tk thread before the first background query.
        gc.collect()
        try:
            self.root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(f"Tk display unavailable: {exc}")
        self.addCleanup(self.root.destroy)
        self.root.geometry("575x300+12000+12000")
        scale = self.root.tk.call("tk", "scaling")
        self.addCleanup(self.root.tk.call, "tk", "scaling", scale)
        configure_theme(self.root)
        backend = patch("antigravity_service_panel.service")
        confirm = patch("antigravity_service_panel.messagebox.askyesno")
        self.backend = backend.start()
        self.addCleanup(backend.stop)
        self.confirm = confirm.start()
        self.addCleanup(confirm.stop)
        self.changed = Mock()

    def wait(self, panel):
        deadline = time.monotonic() + 3
        while panel.busy and time.monotonic() < deadline:
            self.root.update()
            time.sleep(.005)
        self.root.update()
        self.assertFalse(panel.busy)

    def create(self, status=ABSENT, *, active=False):
        self.backend.status.return_value = status
        panel = ServicePanel(self.root, tun_active=active, on_change=self.changed)
        panel.pack(fill="x")
        self.wait(panel)
        return panel

    def test_install_requires_confirmation_then_switches_without_an_extra_save(self):
        p = self.create()
        self.assertEqual(p.mode.get(), "portable")
        self.assertEqual(p.status["text"], ABSENT["message"])
        self.assertTrue(p.modes["service"].instate(["disabled"]))
        self.assertTrue(p.buttons["repair"].instate(["disabled"]))
        self.confirm.return_value = False
        p.buttons["install"].invoke()
        self.backend.manage.assert_not_called()
        self.changed.assert_not_called()

        self.confirm.return_value = True
        self.backend.manage.return_value = RUNNING
        p.buttons["install"].invoke()
        self.assertTrue(p.busy)
        self.wait(p)
        self.backend.manage.assert_called_once_with("install")
        self.assertEqual(p.mode.get(), "service")
        self.assertIn("v1.1.0", p.version["text"])
        self.assertTrue(p.buttons["install"].instate(["disabled"]))
        self.changed.assert_called_once_with()
        self.backend.select.assert_not_called()

    def test_select_persists_each_change_and_restores_previous_mode_on_failure(self):
        p = self.create(RUNNING)
        self.backend.select.side_effect = [dict(RUNNING, enabled=False), OSError("写入失败"), RUNNING]
        p.modes["portable"].invoke()
        self.wait(p)
        self.backend.select.assert_called_once_with(False)
        self.assertEqual(p.mode.get(), "portable")
        p.modes["service"].invoke()
        self.wait(p)
        self.backend.select.assert_called_with(True)
        self.assertIn("写入失败", p.notice["text"])
        self.assertEqual(p.mode.get(), "portable")
        self.changed.assert_called_once_with()
        p.modes["service"].invoke()
        self.wait(p)
        self.assertEqual(p.mode.get(), "service")
        self.assertEqual(self.changed.call_count, 2)
        self.confirm.assert_not_called()
        self.backend.manage.assert_not_called()

    def test_unavailable_service_can_be_repaired_or_uninstalled(self):
        p = self.create(dict(RUNNING, ready=False, message="服务已停止，请修复服务"))
        self.assertIn("便携模式", p.notice["text"])
        self.assertTrue(p.modes["service"].instate(["disabled"]))
        self.assertTrue(p.modes["portable"].instate(["!disabled"]))
        self.confirm.return_value = True
        self.backend.manage.side_effect = [RuntimeError("取消授权"), RUNNING, ABSENT]
        for action in ("repair", "repair", "uninstall"):
            p.buttons[action].invoke()
            self.wait(p)
            self.backend.manage.assert_called_with(action)
            if self.backend.manage.call_count == 1:
                self.assertIn("当前 Windows 用户", self.confirm.call_args.args[1])
                self.assertIn("取消授权", p.notice["text"])
                self.changed.assert_not_called()
        self.assertEqual(self.confirm.call_count, 3)
        self.assertEqual(self.changed.call_count, 2)
        self.assertEqual(p.mode.get(), "portable")
        self.assertTrue(p.buttons["install"].instate(["!disabled"]))

    def test_active_tun_allows_refresh_only(self):
        p = self.create(RUNNING, active=True)
        self.assertIn("关闭 TUN", p.notice["text"])
        for button in [*p.buttons.values(), *p.modes.values()]:
            self.assertTrue(button.instate(["disabled"]))
            button.invoke()
        p.refresh.invoke()
        self.wait(p)
        self.assertEqual(self.backend.status.call_count, 2)
        self.backend.select.assert_not_called()
        self.backend.manage.assert_not_called()
        self.confirm.assert_not_called()
        self.changed.assert_not_called()

    def test_management_is_off_thread_and_disables_duplicate_commands(self):
        p = self.create()
        threads, release = [], threading.Event()

        def install(action):
            threads.append(threading.get_ident())
            release.wait(2)
            return RUNNING

        self.backend.manage.side_effect = install
        self.confirm.return_value = True
        p.buttons["install"].invoke()
        try:
            self.root.update()
            self.assertTrue(p.busy)
            for button in [*p.buttons.values(), *p.modes.values(), p.refresh]:
                self.assertTrue(button.instate(["disabled"]))
                button.invoke()
        finally:
            release.set()
        self.wait(p)
        self.assertNotEqual(threads, [threading.get_ident()])
        self.backend.manage.assert_called_once_with("install")
        self.backend.status.assert_called_once_with()
        self.changed.assert_called_once_with()

    def test_read_failure_retries_and_layout_fits_settings(self):
        for scale, width in ((1.33, 540), (1.67, 600), (2.0, 665)):
            self.root.tk.call("tk", "scaling", scale)
            self.root.geometry(f"{width}x300+12000+12000")
            self.backend.status.side_effect = [
                RuntimeError("查询失败"),
                dict(RUNNING, version="v1.0.0", ready=False, message="服务版本与主程序不匹配，请修复服务")]
            p = self.create()
            self.assertIn("查询失败", p.notice["text"])
            self.assertTrue(p.buttons["install"].instate(["disabled"]))
            p.refresh.invoke()
            self.wait(p)
            self.assertIn("修复服务", p.status["text"])
            self.assertIn("v1.0.0", p.version["text"])
            self.assertLessEqual(p.winfo_reqwidth(), width)
            self.assertLessEqual(p.winfo_reqheight(), 270)
            self.assertLess(p.buttons["uninstall"].winfo_x() + p.buttons["uninstall"].winfo_width(),
                            p.refresh.winfo_x())
            p.destroy()
            del p
            gc.collect()
