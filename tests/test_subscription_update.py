"""Offline subscription schedule, retry and transaction tests."""

from concurrent.futures import CancelledError
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from queue import Queue
from tempfile import TemporaryDirectory
from threading import Event, Thread
from unittest import TestCase
from unittest.mock import Mock, patch

from antigravity_node_picker import serve
from antigravity_routes import ClientRoutes
from antigravity_subscription_update import (
    DEFAULT_SCHEDULE, SubscriptionBatch, UpdateSchedule, retry_nodes, save_schedule, validate_schedule,
)
from antigravity_subscriptions import SubscriptionStore


class ScheduleTests(TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name)
        self.now = datetime(2026, 12, 17, 22, 41).timestamp()

    def test_only_at_selected_local_time_each_day(self):
        save_schedule(self.path, dict(DEFAULT_SCHEDULE, time="22:42"))
        timer = UpdateSchedule(self.path, self.now)
        self.assertFalse(timer.take_due(self.now + 59))
        self.assertTrue(timer.take_due(self.now + 60))
        self.assertFalse(timer.take_due(self.now + 61))
        self.assertFalse(timer.take_due(self.now + 60 + 12 * 3600))
        self.assertTrue(timer.take_due(self.now + 60 + 86400))
        self.assertTrue(timer.take_due(self.now + 5 * 86400))
        self.assertFalse(timer.take_due(self.now + 5 * 86400 + 1))
        self.assertEqual(timer.due, self.now + 5 * 86400 + 60)

    def test_startup_optional_off_overrides_it_and_edits_take_effect_immediately(self):
        timer = UpdateSchedule(self.path, self.now)
        self.assertFalse(timer.take_due(self.now))
        self.assertEqual(timer.due, datetime(2026, 12, 18, 9).timestamp())
        save_schedule(self.path, dict(DEFAULT_SCHEDULE, startup=True))
        timer = UpdateSchedule(self.path, self.now)
        self.assertTrue(timer.take_due(self.now))
        self.assertFalse(timer.take_due(self.now + 1))
        timer.reset(dict(DEFAULT_SCHEDULE, time="00:00"), self.now)
        self.assertEqual(timer.due, datetime(2026, 12, 18).timestamp())
        save_schedule(self.path, dict(DEFAULT_SCHEDULE, enabled=False, startup=True))
        self.assertFalse(UpdateSchedule(self.path, self.now).take_due(self.now + 100 * 86400))

    def test_invalid_config_does_not_trigger_downloads(self):
        for invalid in (dict(enabled=1), dict(startup="false"), dict(time="24:00"), dict(time="9:0")):
            with self.assertRaises(ValueError):
                validate_schedule(dict(DEFAULT_SCHEDULE, **invalid))
        (self.path / "subscription-update.json").write_text("{", encoding="utf-8")
        timer = UpdateSchedule(self.path, self.now)
        self.assertTrue(timer.error)
        self.assertFalse(timer.take_due(self.now + 86400))


def catalog(profiles):
    return {k: v.read_text().split() for k, v in profiles.items()}


class UpdateTests(TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.store = SubscriptionStore(data_dir=folder.name, verge_dir=folder.name)
        self.store.save([
            dict(id=k, name=k, source=f"https://{k}.invalid/private-token", kind="url",
                 updated_at=123, cache=self.store._store_payload(b"hk jp us uk")) for k in "ab"
        ])
        self.routes = ClientRoutes(self.store)
        self.routes.read_catalog = catalog
        self.routes.load()
        self.visits = []

        @contextmanager
        def route(choice):
            self.visits.append(choice)
            yield 21000 + len(self.visits)

        self.routes._download_route = route

    def test_retry_is_bounded_and_preserves_priorities(self):
        self.assertEqual(retry_nodes({"a": ["hk", "jp"], "b": ["us"]},
                                    [None, ("a", "jp"), ("a", "jp"), ("b", "invalid")]),
                         [("a", "jp"), ("a", "hk"), ("b", "us")])
        self.routes.remember("codex", ("a", "uk"))
        self.routes.cores["codex"] = Mock()
        batch = SubscriptionBatch(self.routes, ("b", "us"))
        with patch("antigravity_subscriptions._download",
                   side_effect=[ValueError("offline"), ValueError("failed"), (b"hk uk", None)]) as down:
            batch.prepare(self.routes.entries, ("a",))
        self.assertEqual([c.args[1] for c in down.call_args_list], [None, 21001, 21002])
        self.assertEqual(self.visits, [("a", "uk"), ("b", "us")])
        self.routes.cores["codex"].choose.assert_not_called()

    def test_all_failed_never_overwrite_cache_or_log_private_url(self):
        old = self.store.config.read_bytes()
        batch = SubscriptionBatch(self.routes)
        with patch("antigravity_subscriptions._download", side_effect=ValueError("private-token")) as down:
            self.assertEqual(batch.publish(self.routes, batch.automatic(), None), ({}, set()))
        self.assertEqual(down.call_count, 8)
        self.assertNotIn("private-token", str(batch.messages))
        self.assertEqual(old, self.store.config.read_bytes())

    def test_partial_refresh_and_selected_node_removed_mid_download(self):
        batch = SubscriptionBatch(self.routes)
        with patch("antigravity_subscriptions._download", return_value=(b"sg jp", None)):
            staged = batch.automatic()
        self.routes.remember("codex", ("a", "hk"))
        quotas, changed = batch.publish(self.routes, staged, None)
        self.assertEqual(changed, {"b"})
        self.assertEqual(quotas, {"b": None})
        rows = self.store.load()
        self.assertEqual(rows[0]["updated_at"], 123)
        self.assertGreater(rows[1]["updated_at"], 123)
        self.assertEqual(self.routes.catalog["b"], ["sg", "jp"])
        self.assertEqual(self.routes.choice("codex"), ("a", "hk"))
        self.assertEqual(self.routes.catalog["a"], ["hk", "jp", "us", "uk"])
        self.assertEqual(self.store.prepare([dict(rows[1], name="new")], rows)[0]["updated_at"],
                         rows[1]["updated_at"])

    def test_system_choice_and_disk_errors_preserve_previous_state(self):
        batch = SubscriptionBatch(self.routes)
        with patch("antigravity_subscriptions._download", return_value=(b"sg", None)):
            staged = batch.automatic()
        with patch.object(self.store, "save", side_effect=OSError):
            with self.assertRaises(OSError):
                batch.publish(self.routes, staged, None)
        self.assertEqual(self.routes.entries, self.store.load())
        self.assertEqual(batch.publish(self.routes, staged, ("b", "hk"))[1], {"a"})
        with self.assertRaises(CancelledError):
            batch.publish(self.routes, staged, None)

    def test_local_clash_file_never_uses_proxy(self):
        row = dict(self.routes.entries[0], source="local.yaml", kind="clash")
        source = self.store.verge_dir / "profiles" / "local.yaml"
        source.parent.mkdir()
        source.write_bytes(b"local")
        with patch("antigravity_subscriptions._download") as down:
            self.routes.save_subscriptions([row], ())
            source.write_bytes(b"new")
            work = SubscriptionBatch(self.routes)
            work.publish(self.routes, work.automatic(), None)
            down.assert_not_called()
        self.assertEqual(self.routes.catalog, {"a": ["new"]})
        self.assertFalse(self.visits)

    def test_controller_remains_available_and_accepts_schedule_changes_during_download(self):
        save_schedule(self.store.data_dir, dict(DEFAULT_SCHEDULE, startup=True))
        commands, events = Queue(), Queue()
        started, release = Event(), Event()

        def download(*args, **kwargs):
            started.set()
            if not release.wait(6):
                raise AssertionError("controller blocked")
            return b"new", None

        def receive(kind):
            while True:
                msg = events.get(timeout=5)
                self.assertNotIn(msg[0], {"failed", "fatal", "startup_error"}, msg)
                if msg[0] == kind:
                    return msg

        with patch("antigravity_subscriptions.SubscriptionStore", return_value=self.store), \
                patch("antigravity_node_picker.ClientRoutes", return_value=self.routes), \
                patch("antigravity_node_picker.read_choice", return_value=None), \
                patch("antigravity_traffic.fetch_quota", return_value=None), \
                patch("antigravity_subscriptions._download", side_effect=download):
            thread = Thread(target=serve, args=(commands, events))
            thread.start()
            try:
                receive("ready")
                self.assertTrue(started.wait(4))
                commands.put(("manage", None))
                self.assertTrue(receive("manager")[3]["startup"])
                release.set()
                self.assertEqual(receive("auto_updated")[5], {"a", "b"})
                commands.put(("schedule", dict(DEFAULT_SCHEDULE, enabled=False)))
                commands.put(("manage", None))
                self.assertFalse(receive("manager")[3]["enabled"])
                commands.put(("save", (self.store.load(), ("a",), None)))
                self.assertEqual(receive("saved")[2]["a"], ["new"])
            finally:
                release.set()
                commands.put(("close", None))
                thread.join(8)
                self.assertFalse(thread.is_alive())
        self.assertNotIn("private-token", (self.store.data_dir / "logs/antiwall.log").read_text("utf-8"))
