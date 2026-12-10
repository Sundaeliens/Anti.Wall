"""Verify that concurrent starts share only the same trusted installed revision."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

if os.name == "nt":
    import antigravity_node_core as core


@unittest.skipUnless(os.name == "nt", "requires Windows file-sharing semantics")
class PrivateCoreImageTests(unittest.TestCase):
    def test_parallel_reuse_upstream_replacement_and_cleanup(self):
        with tempfile.TemporaryDirectory() as test_dir:
            source = Path(test_dir) / "installed.exe"
            source.write_bytes(b"original")
            cache = core._CoreImages()
            self.addCleanup(cache.close)
            with ThreadPoolExecutor(max_workers=4) as workers:
                images = list(workers.map(cache.get, [source] * 8))
            self.assertEqual(len(set(images)), 1)
            first = images[0]
            self.assertEqual(first.name, core.PRIVATE_CORE_NAME)
            with self.assertRaises(PermissionError):
                first.write_bytes(b"overwritten")
            with self.assertRaises(PermissionError):
                first.unlink()

            update = source.with_name("update.exe")
            update.write_bytes(b"replaced")
            # A replacement published with the same size and mtime still has its own file ID.
            os.utime(update, ns=(source.stat().st_atime_ns, source.stat().st_mtime_ns))
            os.replace(update, source)
            second = cache.get(source)
            self.assertNotEqual(second, first)
            self.assertEqual(first.read_bytes(), b"original")
            self.assertEqual(second.read_bytes(), b"replaced")
            cache.close()
            self.assertFalse(first.parent.exists())
            self.assertFalse(second.parent.exists())

    def test_failed_initial_copy_does_not_publish_cache_entry(self):
        with tempfile.TemporaryDirectory() as test_dir:
            source = Path(test_dir) / "installed.exe"
            source.write_bytes(b"installed core")
            cache = core._CoreImages()
            self.addCleanup(cache.close)
            with patch.object(core.shutil, "copyfileobj", side_effect=OSError("unavailable")):
                with self.assertRaises(OSError):
                    cache.get(source)
            self.assertFalse(cache.images)
            self.assertEqual(cache.get(source).read_bytes(), source.read_bytes())
