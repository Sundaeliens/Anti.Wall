"""Exercise independent allowance policy without a real subscription."""

from concurrent.futures import Future
from contextlib import nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.request import Request

from antigravity_subscriptions import SubscriptionStore, _SubscriptionRedirect
from antigravity_traffic import TrafficMonitor, DEFAULT_QUOTA, validate_quota


WEB = dict(id="1", name="甲", kind="url", source="https://billing.invalid/?token=SECRET")
PLAIN = dict(id="2", name="乙", kind="url", source="Http://billing.invalid/?token=SECRET")
VIA = dict(subscription="1", node="test")
QUOTA = dict(total=1000, used=50, updated=23, expire=None)


class QuotaPolicy(unittest.TestCase):
    def setUp(self):
        path = Path(self.enterContext(TemporaryDirectory()))
        self.store = SubscriptionStore(path, path / "verge")
        self.fetch = self.enterContext(patch("antigravity_traffic.fetch_quota", return_value=QUOTA))
        self.monitor = TrafficMonitor(self.store)
        self.addCleanup(self.monitor.close)
        self.monitor.subscriptions([WEB, PLAIN])
        self.routes = self.monitor.routes = SimpleNamespace(
            entries=[WEB, PLAIN], catalog={"甲": ["test"]}, store=self.store,
            _download_route=Mock(return_value=nullcontext(43210)))

    def collect(self):
        for task in self.monitor.pending.values():
            task.exception(timeout=3)
        self.monitor._collect()

    def test_no_http_without_permission_even_when_scheduled(self):
        meter = self.monitor
        meter.poll({}, None)
        self.collect()
        self.assertEqual([c.args[0] for c in self.fetch.call_args_list], [WEB])
        self.assertTrue(meter.snapshot({})["rows"][1]["stale"])
        meter.refresh(allow_http=True)
        self.collect()
        self.assertEqual(self.fetch.call_count, 3)
        self.assertFalse(meter.snapshot({})["rows"][1]["stale"])
        self.assertFalse(meter.options["allow_http"])

    def test_disabled_and_local_policy_survive_restart(self):
        settings = dict(DEFAULT_QUOTA, enabled=False, minutes=45, via="local")
        self.monitor.configure(settings)
        again = TrafficMonitor(self.store)
        self.addCleanup(again.close)
        again.subscriptions([WEB, PLAIN])
        self.assertEqual(again.options, settings)
        again.poll({}, None)
        self.fetch.assert_not_called()
        again.refresh()
        again.close()
        self.fetch.assert_called_once_with(WEB, self.store.verge_dir, local=True)
        self.assertNotIn("SECRET", again.quota_path.read_text())

    def test_interval_and_cancellation_on_policy_change(self):
        meter = self.monitor
        queued, running = Future(), Future()
        running.set_running_or_notify_cancel()
        with patch("antigravity_traffic.time.monotonic", return_value=20) as now, \
                patch.object(meter.pool, "submit", side_effect=[queued, running]):
            meter.configure(dict(DEFAULT_QUOTA, minutes=17, allow_http=True))
            now.return_value += 1019
            meter.poll({}, None)
            self.assertFalse(meter.pending)
            now.return_value += 1
            meter.poll({}, None)
            self.assertEqual(len(meter.pending), 2)
            meter.configure(dict(DEFAULT_QUOTA, enabled=False))
            self.assertTrue(queued.cancelled())
            running.set_result(QUOTA)
            meter.poll({}, None)
            self.assertFalse(meter.accounts)

    def test_node_batch_follows_id_after_rename_and_stops_on_removal(self):
        self.monitor.configure(dict(DEFAULT_QUOTA, via=VIA, allow_http=True))
        self.routes.entries = [dict(WEB, name="改名"), PLAIN]
        self.routes.catalog = {"改名": ["test"]}
        self.monitor.refresh(automatic=True)
        self.collect()
        self.routes._download_route.assert_called_once_with(("改名", "test"))
        self.assertEqual([c.kwargs for c in self.fetch.call_args_list], [{"proxy_port": 43210}] * 2)
        self.routes.entries = [PLAIN]
        self.assertIn("不可用", self.monitor.refresh(automatic=True))
        self.assertFalse(self.monitor.pending)
        self.assertEqual(self.fetch.call_count, 2)
        self.assertTrue(all(r["stale"] and r["used"] == 50 for r in self.monitor.snapshot({})["rows"]))

    def test_node_failure_keeps_cache_and_no_direct_retry(self):
        self.monitor.configure(dict(DEFAULT_QUOTA, via=VIA))
        self.monitor.subscriptions([WEB], {"1": QUOTA})
        self.routes._download_route.side_effect = RuntimeError("SECRET")
        self.monitor.refresh()
        self.collect()
        self.fetch.assert_not_called()
        self.assertNotIn("SECRET", self.monitor.sync_notice)
        self.assertIn("失败", self.monitor.sync_notice)
        row = self.monitor.snapshot({})["rows"][0]
        self.assertTrue(row["stale"])
        self.assertEqual(row["used"], 50)

    def test_reject_corrupt_settings_and_https_downgrade(self):
        for bad in [False, "12", 0, 1441]:
            with self.assertRaises(ValueError):
                validate_quota(dict(DEFAULT_QUOTA, minutes=bad))
        self.monitor.quota_path.write_bytes(b"{")
        again = TrafficMonitor(self.store)
        self.addCleanup(again.close)
        again.subscriptions([WEB])
        self.assertFalse(again.options["enabled"])
        self.assertTrue(again.refresh())
        self.fetch.assert_not_called()
        reply = Mock()
        with self.assertRaisesRegex(ValueError, "明文"):
            _SubscriptionRedirect().redirect_request(Request(WEB["source"]), reply, 302, "", {}, PLAIN["source"])
        reply.close.assert_called_once()
