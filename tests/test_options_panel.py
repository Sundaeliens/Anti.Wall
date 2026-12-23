"""Verify real Tk controls without making persistent changes or probing the service."""

import gc
import tkinter as tk
import unittest
from unittest.mock import Mock, patch

from antigravity_node_picker import SettingsDialog, configure_theme
from antigravity_outbound import Adapter, DEFAULT_OUTBOUND
from antigravity_system import DEFAULT_SETTINGS
from antigravity_traffic import DEFAULT_QUOTA


class SettingsTests(unittest.TestCase):
    def setUp(self):
        gc.collect()
        self.addCleanup(gc.collect)
        root = tk.Tk()
        self.addCleanup(root.destroy)
        root.withdraw()
        configure_theme(root)
        self.submit = Mock()
        self.nic = Adapter("c" * 32, "Ethernet", 11)
        self.listing = self.enterContext(patch("antigravity_options_panel.adapters", return_value=([self.nic], ())))
        self.enterContext(patch("antigravity_node_picker.stored_app_paths", return_value={}))
        self.enterContext(patch("antigravity_node_picker.default_app_path", return_value=None))
        self.enterContext(patch("antigravity_service_panel.ServicePanel._refresh"))
        self.dialog = SettingsDialog(root, self.submit, dict(DEFAULT_SETTINGS, autostart=False),
            on_change=Mock(), subscriptions=[dict(id="id", name="group", http=True)], catalog={"group": ["node"]})
        self.dialog.withdraw()
        root.update_idletasks()

    def test_pages_save_only_the_current_change_and_keep_unavailable_selection(self):
        dlg = self.dialog
        self.assertEqual(dlg.outbound.values(), DEFAULT_OUTBOUND)
        self.assertEqual(dlg.quota.validated(), DEFAULT_QUOTA)
        dlg.tabs.select(dlg.outbound)
        dlg.outbound.enabled.set(True)
        dlg.outbound._toggle()
        dlg.outbound.combo.current(1)
        dlg.quota.minutes.set("31")
        dlg.save()
        self.assertEqual(self.submit.call_args.args[:2],
                         ("outbound_options", dict(DEFAULT_OUTBOUND, enabled=True, adapter=self.nic.key)))
        dlg.finish_save()
        self.listing.return_value = ([], ())
        dlg.outbound.refresh()
        self.assertEqual(dlg.outbound.values()["adapter"], self.nic.key)
        self.assertIn("不可用", dlg.outbound.combo.get())
        dlg.tabs.select(dlg.quota)
        dlg.quota.route.current(2)
        dlg.save()
        self.assertEqual(self.submit.call_args.args[:2],
                         ("quota_options", dict(DEFAULT_QUOTA, minutes=31, via=dict(subscription="id", node="node"))))
        dlg.finish_save()
        self.assertEqual(dlg.saved_pages["quota_options"], dlg.quota.values())

    def test_invalid_interval_cannot_save_and_disabled_time_can_be_corrected(self):
        dlg = self.dialog
        dlg.tabs.select(dlg.quota)
        dlg.quota.minutes.set("0")
        dlg.save()
        self.submit.assert_not_called()
        self.assertIn("1440", dlg.notice.get())
        dlg.quota.minutes.set("1440")
        dlg.quota.enabled.set(False)
        dlg.quota._toggle()
        self.assertTrue(dlg.quota.interval.instate(["disabled"]))
        self.assertTrue(dlg.quota.http.instate(["disabled"]))
        dlg.save()
        self.assertFalse(self.submit.call_args.args[1]["enabled"])
