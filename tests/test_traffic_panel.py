"""Traffic UI checks with synthetic counters only."""

import gc
import time
import tkinter as tk
from tkinter import font
from unittest import TestCase
from unittest.mock import Mock, patch

from antigravity_node_picker import configure_theme
from antigravity_traffic_panel import BLUE, ORANGE, RED, TrafficPanel


def sample(count=1, **changes):
    now = int(time.time())
    rows = [dict(id=str(i), name=f"订阅 {i}", used=1024**3, total=4 * 1024**3,
                 updated=now, expire=None, stale=False, estimated=False, today=0, by_app={})
            for i in range(count)]
    return dict(dict(up=2048, down=1024**2, today=1024**3, syncing=False, last_sync=now,
                     rows=rows), **changes)


class TrafficPanelTests(TestCase):
    @classmethod
    def tearDownClass(cls):
        gc.collect()

    def setUp(self):
        try:
            self.root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(f"Tk display unavailable: {exc}")
        self.addCleanup(self.root.destroy)
        self.root.geometry("950x180+12000+12000")
        scale = self.root.tk.call("tk", "scaling")
        self.addCleanup(self.root.tk.call, "tk", "scaling", scale)
        configure_theme(self.root)
        self.refresh = Mock()

    def panel(self):
        panel = TrafficPanel(self.root, self.refresh)
        panel.pack(fill="x")
        self.root.update()
        return panel

    def test_three_rows_reserved_fold_and_small_screen(self):
        for scale in (1.33, 1.67, 2.0):
            self.root.tk.call("tk", "scaling", scale)
            p = self.panel()
            full = p.winfo_height()
            data = sample(6)
            data["rows"][0]["name"] = "长名称" * 150
            data["rows"][0].update(today=1023 * 1024**2, used=1023 * 1024**2, total=1023 * 1024**3)
            p.render(data)
            self.root.update()
            row = p.rows["0"]
            self.assertLess(row.bar.winfo_x(), row.today.winfo_x())
            self.assertLess(row.today.winfo_x(), row.amount.winfo_x())
            for label in (row.today, row.amount, row.remaining, row.percent):
                width = font.Font(root=self.root, font=label["font"]).measure(label["text"])
                self.assertGreaterEqual(label.winfo_width(), width + 2, (scale, label["text"]))
            self.assertEqual(full, p.winfo_height())
            self.assertTrue(p.scroll.winfo_ismapped())
            p.fold.invoke()
            p.render(data)
            self.root.update()
            self.assertEqual(p.winfo_height(), full - 3 * p.row_height)
            self.assertFalse(p.canvas.winfo_ismapped())
            self.assertFalse(p.scroll.winfo_ismapped())
            self.assertIn("2.00 KB/s", p.up["text"])
            self.assertIn("1.00 MB/s", p.down["text"])
            p.set_max_rows(1)
            p.fold.invoke()
            self.root.update()
            self.assertEqual(p.winfo_height(), full - 2 * p.row_height)
            self.assertTrue(p.scroll.winfo_ismapped())
            self.assertLessEqual(p.fold.winfo_x() + p.fold.winfo_width(), p.winfo_width())
            p.destroy()

    def test_subscriptions_change_without_replacing_rows_or_resetting_scroll(self):
        p = self.panel()
        empty = sample(0, last_sync=None)
        p.render(empty)
        self.root.update()
        self.assertFalse(p.canvas.winfo_ismapped())
        self.assertTrue(p.refresh.instate(["disabled"]))
        data = sample(7)
        p.render(data)
        self.root.update()
        first = p.rows["0"]
        first.amount.event_generate("<MouseWheel>", delta=-120)
        self.root.update()
        position = p.canvas.yview()
        self.assertGreater(position[0], 0)
        data["rows"][0].update(name="改名", used=2 * 1024**3)
        p.render(data)
        self.root.update()
        self.assertEqual(position, p.canvas.yview())
        self.assertIs(first, p.rows["0"])
        self.assertEqual(first.name["text"], "改名")
        self.assertEqual(first.percent["text"], "50.00%")
        self.assertEqual(first.remaining["text"], "剩余 2.00 GB")
        p.render(dict(data, rows=data["rows"][3:5]))
        self.root.update()
        self.assertFalse(first.winfo_exists())
        self.assertFalse(p.scroll.winfo_ismapped())
        self.assertEqual(p.canvas.yview(), (0, 1))
        self.assertEqual(p.canvas.winfo_height(), 2 * p.row_height)

    def test_usage_colors_missing_data_cached_values_and_expiry(self):
        p = self.panel()
        data = sample()
        item = data["rows"][0]
        for amount, color in [(25, BLUE), (82, ORANGE), (97, RED), (108, RED)]:
            item.update(used=amount, total=100, estimated=True)
            p.render(data)
            row = p.rows["0"]
            self.assertEqual(row.bar.itemcget(row.fill, "fill"), color)
            self.assertEqual(row.badge["text"], "估算")
        self.assertEqual(row.remaining["text"], "剩余 0 B")
        self.assertEqual(row.ratio, 1)
        item.update(stale=True)
        p.render(data)
        self.assertEqual(row.badge["text"], "缓存")
        self.assertIn("108 B", row.amount["text"])
        item.update(stale=False, used=None, total=None, estimated=False)
        p.render(data)
        self.assertEqual(row.bar.itemcget(row.fill, "state"), "hidden")
        self.assertEqual(row.badge["text"], "暂无数据")
        item.update(stale=True)
        p.render(data)
        self.assertEqual(row.badge["text"], "同步失败")
        item.update(expire=1)
        p.render(data)
        self.assertEqual(row.badge["text"], "已到期")

    @patch("antigravity_traffic_panel.messagebox.showinfo")
    def test_sync_button_and_click_details(self, info):
        p = self.panel()
        p.render(sample(syncing=True))
        p.refresh.invoke()
        self.refresh.assert_not_called()
        p.render(sample(by_app={"系统代理": 0, "Codex": 1024**3}))
        self.root.update()
        p.refresh.invoke()
        self.refresh.assert_called_once_with()
        p.today.event_generate("<Button-1>")
        self.assertIn("Codex    1.00 GB", info.call_args.args[1])
        row = p.rows["0"]
        row.percent.event_generate("<Button-1>")
        self.root.update()
        self.assertIn("套餐到期", row.details.quota["text"])
        self.assertIn("上次同步", row.details.quota["text"])
        self.assertEqual(row.today["text"], "今日 0 B")
        self.assertIn("今天还没有记录", row.details.apps.item(row.details.apps.get_children()[0], "values")[0])
        self.assertFalse(row.details.scroll.winfo_ismapped())

    def test_details_use_selected_subscription_only_and_update_while_open(self):
        p = self.panel()
        data = sample(2, by_app={"Other": 1024})
        data["rows"][0].update(today=1024, by_app={"Other": 1024})
        item = data["rows"][1]
        item.update(used=None, total=None, today=3072, by_app={"A": 1024, "B": 2048, "C": 0})
        p.render(data)
        self.root.update()
        row = p.rows["1"]
        self.assertEqual(row.today["text"], "今日 3.00 KB")
        row.today.event_generate("<Button-1>")
        self.root.update()
        detail = row.details
        self.assertEqual(detail.name["text"], "订阅 1")
        self.assertEqual(detail.today["text"], "今日已用  3.00 KB")
        self.assertEqual([detail.apps.item(i, "values") for i in detail.apps.get_children()],
                         [("B", "2.00 KB"), ("A", "1.00 KB")])
        self.assertIn("未提供", detail.note["text"])
        item.update(by_app={f"程序 {i}": i for i in range(1, 51)}, today=1275)
        p.render(data)
        self.root.update()
        self.assertTrue(detail.scroll.winfo_ismapped())
        self.assertLess(detail.winfo_height(), self.root.winfo_screenheight())
        detail.apps.yview_moveto(1)
        position = detail.apps.yview()
        self.assertGreater(position[0], 0)
        item.update(today=1276, by_app={**item["by_app"], "程序 50": 51})
        p.render(data)
        self.root.update()
        self.assertEqual(detail.apps.yview(), position)
        self.assertEqual(detail.today["text"], "今日已用  1.25 KB")
        item.update(today=0, by_app={})
        p.render(data)
        self.root.update()
        self.assertEqual(detail.today["text"], "今日已用  0 B")
        self.assertFalse(detail.scroll.winfo_ismapped())
        self.assertEqual(len(detail.apps.get_children()), 1)
        p.render(sample(1))
        self.assertFalse(detail.winfo_exists())
