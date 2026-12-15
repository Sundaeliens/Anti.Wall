"""No network or live profiles. Only temporary files and synthetic responses."""

from contextlib import nullcontext
from email.message import Message
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from antigravity_quota import fetch_quota, parse_header
from antigravity_subscriptions import SubscriptionStore, _clash_items, _download, _SelectedNodeProxy


URL = dict(kind="url", name="First", id="A", source="https://test.invalid/list?token=not-for-logs")
HEADER = "Total = 1000; download=500; unknown=ignored; UPLOAD=40; expire=1950000000"
BODY = b"proxies: []\n"


def response(header=HEADER):
    stream = BytesIO(BODY)
    stream.headers = Message()
    stream.headers["Content-Length"] = str(len(BODY))
    if header is not None:
        stream.headers["subscription-userinfo"] = header
    return stream


class QuotaTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.store = SubscriptionStore(self.folder / "config", self.folder)

    def test_quota_lookup_only_reads_headers_and_closes(self):
        stream = response()
        with patch("antigravity_subscriptions.build_opener") as build, \
                patch.object(stream, "read1", side_effect=AssertionError), \
                patch.object(stream, "read", side_effect=AssertionError), \
                patch("antigravity_quota.time.time", return_value=1810000000):
            build.return_value.open.return_value = stream
            usage = fetch_quota(URL, self.folder)
            request = build.return_value.open.call_args.args[0]
            self.assertEqual(request.get_method(), "GET")
            self.assertEqual(request.get_header("User-agent"), "clash.meta")
            self.assertEqual(build.return_value.open.call_args.kwargs["timeout"], 8)
            self.assertEqual(usage, dict(used=540, total=1000, expire=1950000000, updated=1810000000))
        self.assertTrue(stream.closed)
        self.assertFalse(self.store.config.exists())

    def test_missing_unlimited_or_invalid_metadata(self):
        for value in [None, "", "not metadata", "total=300;download=200", "upload=0;download=1;total=0"]:
            self.assertIsNone(parse_header(value))
        for value in ["-1", "3.5", "not-for-logs", "1" * 50, "1; TOTAL=2"]:
            with self.assertRaises(ValueError) as err:
                parse_header(f"upload=20;download=5;total={value}")
            self.assertNotIn("not-for-logs", str(err.exception))
        exhausted = parse_header("upload=40;download=80;total=100;expire=0")
        self.assertEqual(exhausted["used"], 120)
        self.assertIsNone(exhausted["expire"])

    def test_empty_optional_expiry_does_not_discard_usage(self):
        for expiry in ("", " ", "0", "null"):
            row = parse_header(f"upload=10; download=25; total=100; expire={expiry}")
            self.assertEqual((row["used"], row["total"], row["expire"]), (35, 100, None))

    def test_failed_request_does_not_leak_source(self):
        with patch("antigravity_subscriptions.build_opener") as build:
            build.return_value.open.side_effect = OSError(URL["source"])
            with self.assertRaises(ValueError) as err:
                fetch_quota(URL, self.folder)
            self.assertNotIn("not-for-logs", str(err.exception))

    def test_selected_proxy_refresh_collects_quota_once_and_keeps_body(self):
        with patch("antigravity_subscriptions.build_opener") as build:
            build.return_value.open.return_value = response()
            current = self.store.prepare([URL], [URL], refresh_ids={"A"}, proxy_route=nullcontext(12345))
            build.return_value.open.assert_called_once()
            proxy = next(h for h in build.call_args.args if isinstance(h, _SelectedNodeProxy))
            self.assertEqual(proxy.address, "127.0.0.1:12345")
            self.assertEqual(self.store.take_quotas()["A"]["used"], 540)
            self.assertEqual(self.store.take_quotas(), {})
            self.assertEqual(self.store.profiles(current)["First"].read_bytes(), BODY)
            self.assertEqual(set(current[0]), set(URL) | {"cache"})
            self.store.prepare([dict(URL, name="Second")], current)
            self.store.prepare([], current)
            build.return_value.open.assert_called_once()
            self.assertEqual(self.store.take_quotas(), {})
            build.return_value.open.return_value = response()
            self.assertEqual(_download(URL["source"]), BODY)

    def test_partial_failure_discards_quotas_and_bad_counter_does_not_block_nodes(self):
        with patch("antigravity_subscriptions.build_opener") as build:
            build.return_value.open.side_effect = [response("upload=3;download=5;total=x"), response(),
                                                   response(None), OSError("no response")]
            self.store.prepare([URL], [])
            self.assertEqual(self.store.take_quotas(), {"A": None})
            self.store.prepare([URL], [])
            with self.assertRaises(ValueError):
                self.store.prepare([URL, dict(URL, name="Second", id="B")], [])
            self.assertEqual(self.store.take_quotas(), {})

    def test_clash_uses_own_extra_only_preserves_time_and_never_fetches_url(self):
        profiles = """items:
  - uid: first
    type: remote
    name: Same
    file: old.yaml
    extra:
      total: 1000
      upload: 1
      download: 0
    updated: 1500000000
  - uid: second
    type: remote
    name: Same
    file: "selected.yaml"
    url: https://test.invalid/secret
    extra:
      upload: 25
      download: 30
      expire: 0
      total: 200
    option:
      download: 500
    updated: 1800000000
"""
        entry = dict(kind="clash", source="selected.yaml", name="Local label", id="other")
        (self.folder / "profiles.yaml").write_text(profiles, encoding="utf-8-sig")
        (self.folder / "profiles").mkdir()
        (self.folder / "profiles" / entry["source"]).write_bytes(BODY)
        expected = dict(total=200, used=55, updated=1800000000, expire=None)
        self.assertNotIn("secret", repr(_clash_items(profiles)))
        with patch("antigravity_subscriptions.build_opener", side_effect=AssertionError):
            self.assertEqual(fetch_quota(entry, self.folder), expected)
            self.assertEqual(self.store.imports(), {"selected.yaml": "Same"})
            self.store.prepare([entry], [])
            self.assertEqual(self.store.take_quotas(), {"other": expected})
            with self.assertRaises(ValueError):
                fetch_quota(dict(entry, source="missing.yaml"), self.folder)


if __name__ == "__main__":
    unittest.main()
