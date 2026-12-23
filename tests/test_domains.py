"""Exercise the real local history and rule files without DNS or Windows changes."""

from contextlib import closing
from datetime import date, datetime, timedelta
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import antigravity_domains as domains
from antigravity_route_log import RouteJournal
import antigravity_system as system


class DomainHistoryTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        self.path = domains.history_path(self.directory)
        self.names = {"codex": "Codex", "claude": "Claude"}
        self.health = []
        self.dns = self.enterContext(patch.object(domains, "lookup_cached_domains", return_value={}))
        self.today = date(2026, 6, 30)
        self.enterContext(patch.object(domains, "date")).today.return_value = self.today
        self.clock = self.enterContext(patch.object(domains, "datetime"))
        self.clock.now.return_value = datetime(2026, 6, 30, 8)

    def monitor(self):
        return closing(domains.DomainMonitor(self.directory, self.names, self.health.append))

    def rows(self):
        return domains.read_day(self.path, self.today.isoformat())

    def test_read_between_database_creation_and_initial_schema_commit(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN")
            db.execute("CREATE TABLE observations(id INTEGER, day TEXT, last INTEGER)")
            db.execute("INSERT INTO observations VALUES(1, ?, 123)", (self.today.isoformat(),))
            self.assertEqual(self.rows(), [])
            db.commit()
            self.assertEqual(self.rows()[0]["id"], 1)

    def test_history_survives_restart_and_groups_by_route_port_and_identity(self):
        self.assertEqual(self.rows(), [])
        self.assertFalse(self.path.exists())
        with self.monitor() as monitor:
            monitor.connection("codex", "API.Test.", 443, "A", "codex")
            monitor.connection("codex", "api.test", 443, "B", "codex")
            monitor.connection("codex", "api.test", 8443, "A", "codex")
            monitor.connection("system", "api.test", 443, "A", "codex")
            monitor.connection("system", "api.test", 443, "A", None)
            monitor.connection("tun", "api.test", 443, "A", "removed-app")
            monitor.connection("tun", "api.test", 443, "A", "claude")
        self.clock.now.return_value += timedelta(hours=1)
        with self.monitor() as monitor:
            monitor.connection("codex", "api.test", 443, "A", "codex")
        rows = self.rows()
        self.assertEqual(len(rows), 7)
        first = rows[0]
        self.assertEqual((first["source"], first["client"], first["port"], first["route"], first["hits"]),
                         ("专用代理", "codex", 443, "A", 2))
        self.assertLess(first["first"], first["last"])
        self.assertTrue(all(domains.candidates(r) == ("api.test",) for r in rows))
        self.assertEqual({(r["source"], r["client"]) for r in rows if r["source"] != "专用代理"},
                         {("系统代理", "system"), ("系统代理", "codex"), ("TUN", "tun"), ("TUN", "claude")})
        self.dns.assert_not_called()
        self.assertEqual(self.health, [])

    def test_public_peer_keeps_ip_process_and_multiple_untrusted_dns_candidates(self):
        self.dns.return_value = {"8.8.8.8": ("B.TEST.", "a.test", "b.test", "https://PRIVATE", "sk-PRIVATE123.test")}
        with self.monitor() as monitor:
            for pid in (11, 12):
                monitor.public("codex", "8.8.8.8", 443, "C:/PRIVATE/worker.exe", pid)
            monitor.tun_active = True
            monitor.public("codex", "8.8.8.8", 443, "worker.exe", 13)
            monitor.connection("system", "192.168.1.1", 443, "DIRECT", None)
            monitor.flush()
        self.dns.assert_called_once_with({"8.8.8.8"})
        rows = self.rows()
        self.assertNotIn("PRIVATE", str(rows))
        peers = {r["source"]: r for r in rows if r["host"] == "8.8.8.8"}
        self.assertEqual(set(peers), {domains.TCP, domains.TUN_TCP})
        for row in peers.values():
            self.assertEqual(domains.candidates(row), ("a.test", "b.test"))
            self.assertEqual((row["client"], row["process"]), ("codex", "worker.exe"))
        self.assertEqual((peers[domains.TCP]["hits"], peers[domains.TCP]["pid"]), (2, 12))
        self.assertEqual(domains.candidates(dict(peers[domains.TCP], dns="{broken")), ())

    def test_dns_error_leaves_a_usable_ip_and_does_not_log_exception_details(self):
        self.dns.side_effect = OSError("PRIVATE")
        with self.monitor() as monitor:
            monitor.connection("tun", "2001:4860:4860:0:0:0:0:8888", 443, "DIRECT", None)
            monitor.flush()
        row, = self.rows()
        self.assertEqual(row["host"], "2001:4860:4860::8888")
        self.assertEqual(domains.candidates(row), ())
        self.assertIn("DNS", self.health[-1])
        self.assertNotIn("PRIVATE", str(self.health))

    def test_journal_to_database_preserves_exit_and_excludes_credentials(self):
        self.names["codex"] = "token=PRIVATE"
        core = Mock(port=17899)
        core.connection_snapshot.return_value = {
            "ok": ("ok.test", "443", ["https://PRIVATE", "token=PRIVATE", "A" * 230, "订阅 / 节点"]),
            "url": ("https://PRIVATE/api", 443, ["DIRECT"]),
        }
        with self.monitor() as monitor:
            journal = RouteJournal(self.directory)
            journal.on_connection = monitor.connection
            journal.poll({"codex": core})
            monitor.connection("codex", "sk-PRIVATE123.test", 443, "DIRECT", "codex")
            monitor.connection("codex", "bad.test", 65536, "DIRECT", "codex")
        row, = self.rows()
        self.assertEqual(row["host"], "ok.test")
        self.assertTrue(row["route"].endswith("订阅 / 节点"))
        self.assertNotIn(b"PRIVATE", self.path.read_bytes())

    def test_pause_persists_filters_both_inputs_and_preserves_previous_history(self):
        with self.monitor() as monitor:
            monitor.connection("codex", "before.test", 443, "A", "codex")
            monitor.set_enabled(False)
            monitor.public("codex", "8.8.8.8", 443, "worker.exe", 2)
        with self.monitor() as monitor:
            self.assertFalse(monitor.enabled)
            monitor.connection("codex", "paused.test", 443, "A", "codex")
            monitor.set_enabled(True)
            monitor.connection("codex", "after.test", 443, "A", "codex")
        with self.monitor() as monitor:
            self.assertTrue(monitor.enabled)
        self.assertEqual({r["host"] for r in self.rows()}, {"before.test", "after.test"})
        self.dns.assert_not_called()

    def test_clear_discards_buffered_records_and_late_dns_answers(self):
        started, release = Event(), Event()

        def delayed_lookup(addresses):
            started.set()
            release.wait(3)
            return {"8.8.8.8": ("old.test",)}

        self.dns.side_effect = delayed_lookup
        with self.monitor() as monitor:
            monitor.public("codex", "8.8.8.8", 443, "worker.exe", 2)
            monitor.flush()
            try:
                self.assertTrue(started.wait(3))
                monitor.connection("system", "buffered.test", 443, "A", None)
                cleared = monitor.clear()
                monitor.connection("system", "new.test", 443, "A", None)
            finally:
                release.set()
            cleared.result(timeout=5)
        row, = self.rows()
        self.assertEqual(row["host"], "new.test")
        self.assertNotIn(b"old.test", self.path.read_bytes())

    def test_retention_prunes_expired_days_and_oldest_rows(self):
        def kept_days():
            with closing(sqlite3.connect(self.path)) as db:
                return db.execute("SELECT day, hits FROM observations ORDER BY day DESC").fetchall()

        with self.monitor() as monitor:
            for age in (domains.KEEP_DAYS, domains.KEEP_DAYS - 1, 1, 0):
                self.clock.now.return_value = datetime(2026, 6, 30, 8) - timedelta(days=age)
                monitor.connection("codex", "api.test", 443, "A", "codex")
        expected = [((self.today - timedelta(days=age)).isoformat(), 1) for age in (0, 1, domains.KEEP_DAYS - 1)]
        self.assertEqual(kept_days(), expected)
        with patch.object(domains, "MAX_ROWS", 2), self.monitor():
            pass  # Startup also prunes existing history before receiving new connections.
        self.assertEqual(kept_days(), expected[:2])

    def test_storage_failure_reports_health_without_exposing_paths_or_stopping_the_caller(self):
        self.path.parent.touch()
        with self.monitor() as monitor:
            monitor.connection("system", "api.test", 443, "DIRECT", None)
            monitor.flush()
        self.assertIn("失败", self.health[-1])
        self.assertNotIn(str(self.directory), self.health[-1])
        self.assertFalse(self.path.exists())


class DomainRuleTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(TemporaryDirectory()))
        self.win = self.enterContext(patch.object(system, "WinProxy")).return_value
        self.enterContext(patch.object(system, "set_autostart"))
        routes = SimpleNamespace(apps={"codex": {}, "claude": {}}, profiles={}, states=lambda: {})
        self.proxy = system.SystemProxy(directory, routes, Mock())
        self.path = self.proxy.rules_file

    def test_matching_is_ordered_label_bounded_and_prefers_enabled_rules(self):
        exact = dict(domain="api.test", kind="exact", target="codex")
        suffix = dict(domain="api.test", kind="suffix", target="direct")
        disabled = dict(exact, enabled=False)
        self.assertIs(system.matching_rule("api.test", [suffix, exact]), suffix)
        self.assertIs(system.matching_rule("api.test", [disabled, suffix]), suffix)
        self.assertIs(system.matching_rule("api.test", [disabled]), disabled)
        self.assertIs(system.matching_rule("sub.api.test", [exact, suffix]), suffix)
        self.assertIsNone(system.matching_rule("badapi.test", [suffix]))
        self.assertIsNone(system.matching_rule("sub.api.test", [exact]))

    def test_new_exact_rule_is_inserted_before_system_rules_and_applied_to_both_cores(self):
        self.proxy.update("save_rules", [
            dict(domain="old.test", kind="suffix", target="claude", follow_off=False),
            dict(domain="other.test", kind="exact", target="direct")])
        previous = self.proxy.rules[:]
        self.proxy.core, self.proxy.tun = Mock(), Mock()
        self.proxy.add_domain_rule("API.New.Test.", "codex")
        rules = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertEqual(rules, self.proxy.rules)
        self.assertEqual([rules[0], rules[2]], previous)
        self.assertEqual(rules[1], {"domain": "api.new.test", "kind": "exact", "target": "codex",
                                    "enabled": True, "global": False, "follow_off": True, "fail_closed": True})
        for core in (self.proxy.core, self.proxy.tun):
            self.assertEqual(core.configure.call_args.args[2], rules)
        self.win.enable.assert_not_called()
        self.assertFalse(self.proxy.settings_file.exists())

    def test_existing_matches_including_disabled_rules_and_invalid_input_are_never_replaced(self):
        self.proxy.update("save_rules", [
            dict(domain="covered.test", kind="suffix", target="reject"),
            dict(domain="old.test", kind="exact", target="claude", enabled=False)])
        before = self.path.read_bytes()
        for host, target in (("sub.covered.test", "codex"), ("OLD.TEST.", "codex"), ("new.test", "missing"),
                             ("8.8.8.8", "codex"), ("https://new.test/path", "codex"), ("*.new.test", "codex")):
            with self.subTest(host=host), self.assertRaises(ValueError):
                self.proxy.add_domain_rule(host, target)
            self.assertEqual(self.path.read_bytes(), before)

    def test_external_edits_invalid_json_and_removed_rules_are_not_overwritten(self):
        self.proxy.add_domain_rule("old.test", "codex")
        previous = self.proxy.rules[:]
        edit = json.dumps([dict(previous[0], target="claude")]).encode()
        for content in (edit, json.dumps([dict(previous[0], extra="custom")]).encode(), b"{bad", None):
            if content is None:
                self.path.unlink()
            else:
                self.path.write_bytes(content)
            with self.subTest(content=content), self.assertRaises(ValueError):
                self.proxy.add_domain_rule("new.test", "codex")
            self.assertEqual(self.path.read_bytes() if self.path.exists() else None, content)
            self.assertEqual(self.proxy.rules, previous)

    def test_failed_write_restores_both_active_rule_sets(self):
        self.proxy.add_domain_rule("old.test", "codex")
        before, previous = self.path.read_bytes(), self.proxy.rules[:]
        self.proxy.core, self.proxy.tun = Mock(), Mock()
        with patch.object(system, "atomic_write", side_effect=OSError()), self.assertRaises(OSError):
            self.proxy.add_domain_rule("new.test", "claude")
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.proxy.rules, previous)
        for core in (self.proxy.core, self.proxy.tun):
            self.assertEqual(core.configure.call_count, 2)
            self.assertEqual(core.configure.call_args.args[2], previous)
