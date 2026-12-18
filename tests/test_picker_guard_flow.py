from pathlib import Path
from queue import Queue
from threading import Thread
import tempfile
import unittest
from unittest.mock import Mock, patch

from antigravity_node_picker import Picker, serve
from antigravity_subscriptions import SubscriptionStore


class PickerGuardTests(unittest.TestCase):
    @patch("antigravity_node_picker.messagebox.showwarning")
    def test_reconnect_failure_uses_dialog_or_tray_but_not_both(self, warning):
        picker = Mock(closing=False, hidden_to_tray=False)
        Picker.handle(picker, ("reconnect_notice", "等待主窗口稳定"))
        warning.assert_not_called()
        Picker.handle(picker, ("reconnect_warning", "无法确认主窗口"))
        warning.assert_called_once_with("Anti.Wall · 自动接回", "无法确认主窗口", parent=picker.root)
        picker.hidden_to_tray = True
        picker.tray.warn.return_value = True
        Picker.handle(picker, ("reconnect_warning", "存在多个候选"))
        picker.tray.warn.assert_called_once_with("Anti.Wall · 自动接回", "存在多个候选")
        picker.restore_window.assert_not_called()
        warning.assert_called_once()
        picker.tray.warn.return_value = False
        Picker.handle(picker, ("reconnect_warning", "托盘不可用"))
        picker.restore_window.assert_called_once()
        self.assertEqual(warning.call_count, 2)

    def test_custom_app_commands_publish_persisted_rows_and_reject_duplicates(self):
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder) / "config"
            store = SubscriptionStore(data_dir=config, verge_dir=Path(folder) / "verge")
            executable = Path(folder) / "sample.exe"
            executable.touch()
            commands, events = Queue(), Queue()

            def receive(kind):
                while True:
                    event = events.get(timeout=10)
                    if event[0] == kind:
                        return event
                    self.assertNotIn(event[0], ("fatal", "failed", "stopped"), event)

            with patch("antigravity_subscriptions.SubscriptionStore", return_value=store), \
                    patch("antigravity_node_picker.read_choice", return_value=None), \
                    patch("antigravity_routes.configured_app_path", return_value=None):
                worker = Thread(target=serve, args=(commands, events))
                worker.start()
                try:
                    ready = receive("ready")
                    self.assertEqual(set(ready[5]), {"claude", "codex", "antigravity"})
                    commands.put(("add_app", ("测试应用", str(executable), "env")))
                    _, apps, states, selected, _ = receive("apps_changed")
                    self.assertEqual(apps[selected]["name"], "测试应用")
                    self.assertFalse(states[selected]["enabled"])
                    commands.put(("add_app", ("重复应用", str(executable), "env")))
                    self.assertEqual(receive("failed")[1], "add_app")
                    commands.put(("edit_app", (selected, "已改名", str(executable), "chromium")))
                    _, changed, _, same, _ = receive("apps_changed")
                    self.assertEqual(same, selected)
                    self.assertEqual(changed[same]["name"], "已改名")
                    self.assertEqual(changed[same]["port"], apps[selected]["port"])
                    commands.put(("remove_app", selected))
                    _, remaining, states, _, _ = receive("apps_changed")
                    self.assertNotIn(selected, remaining)
                    self.assertNotIn(selected, states)
                finally:
                    commands.put(("close", None))
                    worker.join(10)
                    self.assertFalse(worker.is_alive())

    def test_failed_guard_blocks_launch_and_enable_for_that_client(self):
        with tempfile.TemporaryDirectory() as folder:
            store = SubscriptionStore(data_dir=folder, verge_dir=Path(folder) / "verge")
            commands, events = Queue(), Queue()
            commands.put(("guard_on", "antigravity"))
            commands.put(("enable", ("antigravity", ("test", "node"))))
            commands.put(("launch", "antigravity"))
            commands.put(("enable", ("codex", ("test", "node"))))
            commands.put(("close", None))
            routes = Mock(entries=[], catalog={}, cores={}, ports={"antigravity": 17897, "codex": 17899})
            routes.apps = {"antigravity": {"name": "Antigravity"}, "codex": {"name": "Codex"}}
            routes.choice.return_value = ("test", "node")
            with patch("antigravity_subscriptions.SubscriptionStore", return_value=store), \
                    patch("antigravity_node_picker.ClientRoutes", return_value=routes), \
                    patch("antigravity_node_picker.read_choice", return_value=None), \
                    patch("antigravity_guard.configured_app_path", return_value="test.exe"), \
                    patch("antigravity_guard.guard_targets", side_effect=ValueError("未识别该后台程序。")):
                serve(commands, events)
            routes.launch.assert_not_called()
            routes.select.assert_called_once_with("codex", ("test", "node"), enable=True)
            log = (Path(folder) / "logs/antiwall.log").read_text(encoding="utf-8")
            self.assertIn("Antigravity | 防直连校验失败", log)
            self.assertIn("Codex | 代理开启", log)
            self.assertIn("所选节点=test / node", log)
            self.assertRegex(log, r"开启耗时=\d+ ms，防直连检查=\d+ ms，内核及节点=\d+ ms")

    def test_toggle_stays_pending_until_its_own_port_is_ready(self):
        picker = object.__new__(Picker)
        picker.controls, picker.status = Mock(), Mock()
        picker.pending_enable, picker.busy = "antigravity", True
        picker.handle(("state", {"antigravity": {"enabled": False}}, ""))
        self.assertTrue(picker.busy)
        self.assertEqual(picker.pending_enable, "antigravity")
        picker.handle(("state", {"antigravity": {"enabled": True}}, "代理已开启"))
        self.assertFalse(picker.busy)
        self.assertIsNone(picker.pending_enable)
