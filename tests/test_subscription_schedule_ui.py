"""Offscreen subscription schedule checks with no network, config or worker."""

from datetime import datetime
import gc
import tkinter as tk
import unittest
from unittest.mock import Mock, patch

from antigravity_node_picker import configure_theme
from antigravity_subscription_dialog import ScheduleDialog, SubscriptionDialog


class ScheduleDialogTests(unittest.TestCase):
    @classmethod
    def tearDownClass(cls):
        gc.collect()

    def setUp(self):
        gc.collect()
        try:
            self.root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(f"Tk display unavailable: {exc}")
        self.addCleanup(self.root.destroy)
        self.root.geometry("500x300+12000+12000")
        configure_theme(self.root)
        self.root.update()
        self.save, self.submit = Mock(), Mock()
        self.initial = {"enabled": True, "time": "09:00", "startup": False}
        self.entries = [
            {"id": "a", "name": "A", "kind": "url", "source": "https://a.invalid/",
             "updated_at": int(datetime(2026, 12, 17, 12, 3).timestamp())},
            {"id": "b", "name": "B", "kind": "clash", "source": "fixture.yaml"},
        ]
        self.dialog = SubscriptionDialog(self.root, self.entries, {"fixture.yaml": "B"}, self.submit,
                                         catalog={"A": ["test"]}, schedule=self.initial, on_schedule=self.save)
        self.dialog.geometry("+12000+12000")
        self.root.update()

    def editor(self):
        self.dialog.schedule_button.invoke()
        self.root.update()
        return next(c for c in self.dialog.winfo_children() if isinstance(c, ScheduleDialog))

    def test_http_warning_before_manual_download_without_exposing_token(self):
        self.dialog._new()
        self.dialog.name.set("测试")
        self.dialog.address.set("HTTP://origin.invalid/?token=SECRET")
        self.assertIn("明文", self.dialog.info.cget("text"))
        with patch("antigravity_subscription_dialog.messagebox.askyesno", return_value=False) as question:
            self.dialog._save()
        question.assert_called_once()
        self.assertNotIn("SECRET", str(question.call_args))
        self.submit.assert_not_called()
        self.dialog.address.set("https://origin.invalid/")
        self.assertNotIn("明文", self.dialog.info.cget("text"))

    def test_daily_save_preserves_unsaved_details_and_restores_grab(self):
        self.dialog.name.set("editing")
        box = self.editor()
        self.assertFalse(box.startup.get())
        self.assertFalse(box.daily.instate(["disabled"]))
        box.time.set("21:07")
        box._save()
        expected = dict(self.initial, time="21:07")
        self.save.assert_called_once_with(expected)
        self.assertEqual(self.dialog.schedule, expected)
        self.assertEqual(self.dialog.schedule_label.cget("text"), "每天 21:07")
        self.assertEqual(self.dialog.name.get(), "editing")
        self.assertIs(self.root.grab_current(), self.dialog)
        self.submit.assert_not_called()
        box = self.editor()
        self.assertEqual(box.time.get(), "21:07")
        box._close()
        self.save.assert_called_once()

    def test_switch_disables_both_settings_and_keeps_last_saved_values(self):
        box = self.editor()
        box.startup_check.invoke()
        box._save()
        self.save.assert_called_once_with(dict(self.initial, startup=True))
        self.assertEqual(self.dialog.schedule_label.cget("text"), "启动时 · 每天 09:00")
        box = self.editor()
        box.time.set("bad")
        box.switch.event_generate("<Button-1>")
        self.assertTrue(box.startup_check.instate(["disabled"]))
        self.assertTrue(box.daily.instate(["disabled"]))
        box._save()
        self.save.assert_called_with(dict(self.initial, enabled=False, startup=True))
        self.assertEqual(self.dialog.schedule_label.cget("text"), "自动更新已关闭")
        box = self.editor()
        self.assertTrue(box.daily.instate(["disabled"]))
        box.switch.event_generate("<Button-1>")
        self.assertFalse(box.daily.instate(["disabled"]))
        self.assertFalse(box.startup_check.instate(["disabled"]))
        self.assertTrue(box.startup.get())
        self.assertEqual(box.time.get(), "09:00")
        box._close()

    def test_bad_input_and_save_error_keep_previous_values(self):
        box = self.editor()
        for value in ("24:00", "00:60", "9:01"):
            box.time.set(value)
            box._save()
            self.assertTrue(box.error.get())
        self.save.assert_not_called()
        self.save.side_effect = OSError("sensitive filename")
        box.time.set("00:00")
        box._save()
        self.assertTrue(box.winfo_exists())
        self.assertNotIn("sensitive", box.error.get())
        self.assertEqual(self.dialog.schedule, self.initial)
        box._close()
        self.assertIs(self.root.grab_current(), self.dialog)

    def test_last_update_and_manual_download(self):
        self.dialog._fill(self.entries[1])
        self.assertIn("未记录", self.dialog.last_update.cget("text"))
        self.dialog._fill(self.entries[0])
        self.assertIn("2026-12-17 12:03", self.dialog.last_update.cget("text"))
        self.dialog.download_mode.current(1)
        self.dialog._download_nodes("test")
        self.dialog._refresh()
        self.submit.assert_called_once_with(self.entries, ("a",), ("A", "test"))
        self.assertTrue(self.dialog.schedule_button.instate(["disabled"]))
        self.dialog.saved([dict(self.entries[0], updated_at=self.entries[0]["updated_at"] + 60)],
                          {"A": ["test"]}, {})
        self.assertFalse(self.dialog.schedule_button.instate(["disabled"]))
        self.assertIn("12:04", self.dialog.last_update.cget("text"))
        self.dialog._new()
        self.assertEqual(self.dialog.last_update.cget("text"), "")

    def test_background_refresh_preserves_selection_node_and_draft(self):
        self.dialog.items.selection_set(0)
        self.dialog._select()
        self.dialog.name.set("in progress")
        self.dialog.address.set("https://test.invalid/")
        self.dialog.download_mode.current(1)
        self.dialog._download_nodes("test")
        updated = [dict(self.entries[0], updated_at=self.entries[0]["updated_at"] + 120), self.entries[1]]
        self.dialog.auto_updated(updated, {"A": ["new", "test"]})
        self.assertEqual(self.dialog.entries, updated)
        self.assertEqual(self.dialog.items.curselection(), (0,))
        self.assertEqual(self.dialog.name.get(), "in progress")
        self.assertEqual(self.dialog.address.get(), "https://test.invalid/")
        self.assertEqual(self.dialog.download_node.get(), "test")
        self.assertIn("12:05", self.dialog.last_update.cget("text"))
        self.dialog.auto_updated(updated, {"A": ["new"]})
        self.assertEqual(self.dialog.download_node.get(), "")
        self.assertIn("已移除", self.dialog.notice.get())
