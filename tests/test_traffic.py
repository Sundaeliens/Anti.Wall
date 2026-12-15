"""Traffic accounting using synthetic quotas and no external network."""

from concurrent.futures import Future
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from antigravity_subscriptions import SubscriptionStore
from antigravity_traffic import SYNC_SECONDS, TrafficMonitor


A = dict(id="1", name="甲", kind="url", source="https://a.invalid/?token=SECRET")
B = dict(id="2", name="乙", kind="clash", source="sample.yaml")
QUOTA = dict(total=10000, used=1000, updated=12345, expire=None)


def core(up, down, **connections):
    return SimpleNamespace(traffic_sample=dict(up=up, down=down, connections=connections))


class TrafficTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = SubscriptionStore(tmp.name, Path(tmp.name) / "verge")
        self.meter = TrafficMonitor(self.store)
        self.addCleanup(self.meter.close)
        self.meter.subscriptions([A, B], {"1": QUOTA, "2": QUOTA})
        self.meter.next_sync = float("inf")

    def snapshot(self):
        return self.meter.snapshot({"codex": "Codex", "claude": "Claude"})

    def used(self):
        return [row["used"] for row in self.snapshot()["rows"]]

    def test_dedicated_short_connections_reset_failure_and_switch(self):
        item = core(10, 20)
        listeners = {"codex": item}

        def tick(now, key="甲"):
            with patch("antigravity_traffic.time.monotonic", return_value=now):
                self.meter.poll(listeners, lambda _: (key, "node"))

        tick(1)
        self.assertEqual(self.used(), [1030, 1000])
        self.assertEqual(self.snapshot()["up"], 10)
        tick(2)
        self.assertEqual(self.snapshot()["down"], 0)
        item.traffic_sample = None
        tick(3)
        item.traffic_sample = core(20, 50).traffic_sample
        tick(4)
        self.assertEqual(self.snapshot()["down"], 15)
        item.traffic_sample = core(26, 58, latest=["乙", 4, 6]).traffic_sample
        tick(5, "乙")
        self.assertEqual(self.used(), [1070, 1010])
        listeners["codex"] = core(3, 2)
        tick(6, "乙")
        self.assertEqual(self.used(), [1070, 1015])
        self.assertEqual(self.snapshot()["by_app"], {"Codex": 85})
        self.meter.poll({}, None)
        self.assertEqual(self.snapshot()["up"], 0)
        self.assertEqual(self.snapshot()["today"], 85)

    def test_tun_system_and_apps_share_provider_without_charging_direct(self):
        proxies = {"system": core(9000, 3000, a=["甲", 15, 15], b=["乙", 10, 25]),
                   "tun": core(80000, 30000, a=["乙", 3, 2]), "claude": core(2, 8)}
        self.meter.poll(proxies, lambda _: ("甲", "node"))
        self.assertEqual(self.used(), [1040, 1040])
        proxies["system"].traffic_sample = core(9999, 5000, b=["乙", 10, 45]).traffic_sample
        self.meter.poll(proxies, lambda _: ("甲", "node"))
        self.assertEqual(self.used(), [1040, 1060])
        self.assertEqual(self.snapshot()["today"], 100)
        self.assertEqual(self.snapshot()["by_app"], {"系统代理": 85, "TUN 虚拟网卡": 5, "Claude": 10})

    def test_rename_remove_and_replace_while_request_in_flight(self):
        self.meter.subscriptions([dict(A, name="新名"), B])
        self.assertEqual(self.snapshot()["rows"][0]["name"], "新名")
        self.assertEqual(self.used(), [1000, 1000])
        old = Future()
        old.set_running_or_notify_cancel()
        self.meter.pending[self.meter.groups["新名"]] = old
        self.meter.subscriptions([dict(A, source="https://another.invalid")], {"1": None})
        old.set_result(QUOTA)
        self.meter.poll({}, None)
        self.assertEqual(self.used(), [None])
        self.assertFalse(self.snapshot()["syncing"])
        self.meter.subscriptions([])
        self.assertEqual(self.snapshot()["rows"], [])

    def test_cache_keeps_no_urls_and_does_not_reapply_delta_after_restart(self):
        self.meter.poll({"codex": core(10, 40)}, lambda _: ("甲", "node"))
        self.meter.close()
        cached = self.meter.path.read_text()
        for sensitive in ("SECRET", "invalid", "sample.yaml", "node"):
            self.assertNotIn(sensitive, cached)
        again = TrafficMonitor(self.store)
        self.addCleanup(again.close)
        again.subscriptions([A, B])
        data = again.snapshot({})
        self.assertEqual(data["rows"][0]["used"], 1050)
        self.assertEqual(data["today"], 50)
        self.meter.day = "yesterday"
        self.meter.poll({}, None)
        self.assertEqual(self.snapshot()["today"], 0)
        self.assertEqual(self.used(), [1050, 1000])

    def test_retry_sync_calibration_and_imported_old_snapshot(self):
        self.meter.poll({"codex": core(35, 15), "claude": core(0, 10)},
                        lambda name: ("甲" if name == "codex" else "乙", "node"))
        with patch.object(self.meter.pool, "submit", side_effect=lambda *args: Future()) as submit, \
                patch("antigravity_traffic.time.monotonic", return_value=100) as clock:
            self.meter.refresh()
            self.meter.refresh()
            self.assertEqual(submit.call_count, 2)
            a, b = self.meter.pending.values()
            a.set_exception(OSError("SECRET"))
            b.set_result(QUOTA)
            self.meter.poll({}, None)
            self.assertEqual(self.used(), [1050, 1010])
            self.assertTrue(self.snapshot()["rows"][0]["stale"])
            self.assertNotIn("SECRET", str(self.snapshot()))
            clock.return_value = 100 + SYNC_SECONDS
            self.meter.poll({}, None)
            self.assertEqual(submit.call_count, 4)
            a, b = self.meter.pending.values()
            a.set_result(dict(QUOTA, used=12, updated=20000))
            b.set_result(dict(QUOTA, used=2000, updated=20001))
            self.meter.poll({}, None)
            self.assertEqual(self.used(), [12, 2000])
            self.assertEqual(self.snapshot()["last_sync"], 20001)
            self.assertFalse(self.snapshot()["rows"][0]["stale"])

    def test_corrupt_statistics_do_not_block_startup(self):
        self.meter.path.write_text('{"accounts":["broken"]}')
        again = TrafficMonitor(self.store)
        self.addCleanup(again.close)
        again.subscriptions([A])
        self.assertIsNone(again.snapshot({})["rows"][0]["used"])
