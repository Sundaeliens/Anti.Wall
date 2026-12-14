import tkinter as tk
import unittest
from unittest.mock import Mock

from antigravity_node_picker import CLIENT_PORTS, ProtectionDialog, configure_theme


class ProtectionDialogTests(unittest.TestCase):
    def setUp(self):
        try:
            root = tk.Tk()
        except tk.TclError as error:
            self.skipTest(f"Tk display unavailable: {error}")
        self.addCleanup(root.destroy)
        root.geometry("940x500+10000+10000")
        configure_theme(root)
        root.update_idletasks()
        self.submit = Mock()
        self.dialog = ProtectionDialog(root, self.submit)
        self.dialog.geometry("+10000+10000")
        self.states = {client: dict(guard=False, locked=False, reconnect=False, status="未启用")
                       for client in CLIENT_PORTS}
        self.dialog.render(self.states)
        root.update()

    def controls(self, client):
        table = self.dialog.labels[client].master
        row = self.dialog.labels[client].grid_info()["row"]
        return [table.grid_slaves(row=row, column=col)[0] for col in (1, 2, 3, 5)]

    def test_lock_requires_guard_but_reconnect_is_independent(self):
        guard, lock, reconnect, apply = self.controls("antigravity")
        lock.invoke()
        self.assertTrue(guard.instate(["selected"]))
        reconnect.invoke()
        guard.invoke()
        self.assertFalse(lock.instate(["selected"]))
        self.assertTrue(reconnect.instate(["selected"]))
        apply.invoke()
        self.submit.assert_called_once_with("protection_set", ("antigravity", False, False, True),
                                            "正在处理防直连设置…")
        self.assertTrue(all(control.instate(["disabled"]) for control in self.dialog.controls))

    def test_save_and_remove_one_row_keep_other_drafts(self):
        guard, lock, reconnect, apply = self.controls("codex")
        claude_guard = self.controls("claude")[0]
        claude_guard.invoke()
        lock.invoke()
        reconnect.invoke()
        apply.invoke()
        self.assertEqual(self.submit.call_args.args[1], ("codex", True, True, True))
        self.states["codex"].update(guard=True, locked=True, reconnect=True, status="已校验")
        self.dialog.render(self.states)
        self.assertEqual(self.dialog.labels["codex"]["text"], "已校验")
        self.assertTrue(claude_guard.instate(["selected"]))
        self.assertEqual(self.dialog.labels["claude"]["text"], "待应用")
        guard.invoke()
        reconnect.invoke()
        apply.invoke()
        self.assertEqual(self.submit.call_args.args[1], ("codex", False, False, False))
        self.states["codex"].update(guard=False, locked=False, reconnect=False, status="未启用")
        self.dialog.render(self.states)
        self.assertEqual(self.dialog.labels["codex"]["text"], "未启用")
        self.assertTrue(claude_guard.instate(["selected"]))

    def test_cancelled_authorization_restores_actual_state_and_allows_retry(self):
        self.states["claude"].update(guard=True, status="已防直连")
        self.dialog.render(self.states)
        guard, lock, _, apply = self.controls("claude")
        lock.invoke()
        apply.invoke()
        self.dialog.render(self.states, "已取消管理员授权")
        self.assertTrue(guard.instate(["selected"]))
        self.assertFalse(lock.instate(["selected"]))
        self.assertEqual(self.dialog.labels["claude"]["text"], "已防直连")
        self.assertEqual(self.dialog.notice["text"], "已取消管理员授权")
        self.assertTrue(all(control.instate(["!disabled"]) for control in self.dialog.controls))
