"""Small real archives and an off-screen Tk viewer in isolated directories."""

from datetime import date, datetime, time, timedelta
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import tkinter as tk
import unittest
from unittest.mock import Mock, patch

from antigravity_log_records import archive, history, parse_line, retention, save_retention, summary
from antigravity_log_view import LogView
from antigravity_route_log import RouteJournal


class DiagnosticHistoryTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        self.journal = RouteJournal(self.directory)
        self.journal.POLL_SECONDS = 0
        self.logs = self.journal.path.parent
        self.issues = self.logs / "history" / f"issues-{date.today()}.log"

    def test_bursts_do_not_suppress_individual_domain_events_or_issues(self):
        self.journal.on_connection = Mock()
        core = Mock(port=17899)
        core.connection_snapshot.return_value = {
            str(i): ("target.invalid", 443, ["test"]) for i in range(42)}
        self.journal.poll({"codex": core})
        self.journal.poll({"codex": core})
        self.assertEqual(self.journal.on_connection.call_count, 42)
        self.assertEqual(self.journal.path.read_text("utf8").count("观察到代理连接"), 1)
        self.journal.event("codex", "观察到非回环 TCP", detail="公网对端")
        self.journal.event("codex", "观察到非回环 TCP", detail="公网对端")
        self.journal.event("codex", "已请求正常关闭更新窗口")
        self.journal.event("codex", "观察到非回环 TCP", detail="局域网或特殊地址")
        self.journal.flush()
        self.journal.flush()
        self.assertEqual(self.journal.path.read_text("utf8").count("另有 41 次"), 1)
        rows = [parse_line(line) for line in self.issues.read_text("utf8").splitlines()]
        self.assertEqual([(row[3], row[4]) for row in rows],
                         [("进程监测", True), ("进程监测", True), ("更新接回", False)])

    def test_expiry_is_restricted_to_own_files_and_distinct_intervals(self):
        self.logs.mkdir()
        day = date.today()
        old = day - timedelta(days=2)
        self.journal.path.write_bytes(b"old day")
        timestamp = datetime.combine(old, time(12)).timestamp()
        os.utime(self.journal.path, (timestamp, timestamp))
        folder = self.logs / "history"
        folder.mkdir()
        for name in ("abc.log", "normal-2022-14-01.log", "normal-2022-01-01.log.other"):
            (folder / name).touch()
        for prefix, days in (("issues", 29), ("issues", 30), ("normal", 7)):
            (folder / f"{prefix}-{day - timedelta(days=days)}.log.1").touch()
        self.assertEqual(retention(self.logs), 7)
        archive(self.journal.path, day, 7)
        self.assertEqual(sorted((kind, d) for _, kind, d in history(self.logs)),
                         [("issues", day - timedelta(days=29)), ("normal", old)])
        save_retention(self.logs, 1)
        archive(self.journal.path, day, retention(self.logs))
        self.assertEqual(len(list(folder.iterdir())), 4)
        with self.assertRaises(ValueError):
            save_retention(self.logs, 31)
        self.assertEqual(retention(self.logs), 1)

    def test_summary_does_not_include_arbitrary_event_fields(self):
        lines = ["2026-12-10 08:00:00+08:00 | customSECRET | 自动接回失败 SECRET | token=SECRET",
                 "2026-12-10 09:10:11 | Codex | 观察到非回环 TCP | PID=663 地址=192.0.2.7 公网对端",
                 "bad SECRET | Claude | 失败",
                 "2026-12-10 10:00:00 | Claude | 观察到代理连接 | api.invalid"]
        exported = "\n".join(summary(lines))
        for word in ("SECRET", "192.0.2.7", "663", "api.invalid", "token"):
            self.assertNotIn(word, exported)
        for word in ("自定义应用", "公网对端", "Codex", "自动接回", "需核对"):
            self.assertIn(word, exported)
        self.assertEqual(len(exported.splitlines()), 4)

    @unittest.skipUnless(os.name == "nt", "Windows Tk desktop")
    def test_viewer_search_category_live_append_and_export(self):
        self.journal.event("codex", "自动接回等待中")
        self.journal.event("codex", "代理连接采样失败", detail="PRIVATE")
        self.journal.event("claude", "网络出口不可用")
        root = tk.Tk()
        root.withdraw()
        self.addCleanup(root.destroy)
        view = LogView(root, self.journal.path)
        view.withdraw()
        root.update_idletasks()
        self.assertEqual(len(view.visible), 3)
        self.journal.event("codex", "观察到代理连接", detail="target.invalid")
        with patch("antigravity_log_view.parse_line", wraps=parse_line) as parsed:
            view._update_lines()
            self.assertEqual(parsed.call_count, 1)
        self.assertIn("target.invalid", view.text.get("1.0", "end"))
        view.search.set("TARGET")
        view._update_lines()
        self.assertEqual(len(view.visible), 1)
        view.search.set("")
        view.only_errors.set(True)
        view._update_lines()
        self.assertEqual(len(view.visible), 2)
        view.app.set("Codex")
        view.category.set("进程监测")
        view._filter()
        view._update_lines()
        self.assertEqual(len(view.visible), 1)
        self.assertIn("采样失败", view.visible[0][0])
        report = self.directory / "report.txt"
        with patch("antigravity_log_view.filedialog.asksaveasfilename", return_value=str(report)):
            view.export()
        self.assertNotIn("PRIVATE", report.read_text(encoding="utf-8-sig"))
        view.only_errors.set(False)
        view.category.set("更新接回")
        view._filter()
        view._update_lines()
        self.assertEqual(len(view.visible), 1)
        self.assertIn("自动接回", view.visible[0][0])
