import json
import os
import subprocess
import unittest
from unittest.mock import patch

import antigravity_dns_cache as dns


class DnsCacheTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, SystemRoot=os.environ.get("SystemRoot", r"C:\Windows")))
        if not hasattr(subprocess, "CREATE_NO_WINDOW"):
            self.enterContext(patch.object(subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True))

    @patch.object(subprocess, "check_output")
    def test_no_process_for_empty_local_or_invalid_peers(self, run):
        self.assertEqual(dns.lookup_cached_domains(set()), {})
        self.assertEqual(dns.lookup_cached_domains({
            "127.0.0.1", "10.1.2.3", "::1", "::ffff:192.168.0.1", "fe80::1%2",
            "224.0.0.1", "example.test", "8.8.8.8; Write-Output invalid",
        }), {})
        run.assert_not_called()

    @patch.object(subprocess, "check_output")
    def test_one_hidden_batch_preserves_keys_and_all_distinct_candidates(self, run):
        run.return_value = json.dumps([
            {"ip": "8.8.8.8", "name": "B.test."}, {"ip": "8.8.8.8", "name": "b.test"},
            {"ip": "8.8.8.8", "name": "a.test"}, {"ip": "1.1.1.1", "name": "unrelated.test"},
            {"ip": "2606:4700:4700::1111", "name": "v6.test"},
        ]).encode()
        v6 = "2606:4700:4700:0000:0000:0000:0000:1111"
        actual = dns.lookup_cached_domains({"8.8.8.8", "::ffff:8.8.8.8", "9.9.9.9", v6})
        self.assertEqual(actual, {
            "8.8.8.8": ("a.test", "b.test"), "::ffff:8.8.8.8": ("a.test", "b.test"),
            v6: ("v6.test",),
        })
        run.assert_called_once()
        command, options = run.call_args.args[0], run.call_args.kwargs
        self.assertNotIn("8.8.8.8", " ".join(command))
        self.assertEqual(set(options["input"].split(b",")), {b"8.8.8.8", b"9.9.9.9", b"2606:4700:4700::1111"})
        self.assertEqual(options["creationflags"], subprocess.CREATE_NO_WINDOW)
        self.assertEqual(options["stderr"], subprocess.DEVNULL)
        self.assertLessEqual(options["timeout"], 5)

    @patch.object(subprocess, "check_output")
    def test_untrusted_names_and_empty_cache(self, run):
        names = ["https://domain.test", "a.test/path?token=bad", "token=bad.test", "sk-0123456789.test",
                 "user@host.test", "a.test\nforged.test", "a.test|b.test", "a\u202e.test", "bad..test",
                 "sk-proj-abcdef123.test", "a" * 64 + ".test", "abc-.test", "8.8.8.8", "localhost", None]
        run.return_value = json.dumps([{"ip": "8.8.8.8", "name": name} for name in names]).encode()
        self.assertEqual(dns.lookup_cached_domains({"8.8.8.8"}), {})
        run.return_value = b"[]"
        self.assertEqual(dns.lookup_cached_domains({"8.8.8.8"}), {})

    @patch.object(subprocess, "check_output")
    def test_failure_does_not_disclose_arguments_or_partial_answers(self, run):
        run.side_effect = [FileNotFoundError("private"), subprocess.TimeoutExpired("private", 5),
                           subprocess.CalledProcessError(1, "private"), b"private", b"{}"]
        for _ in range(5):
            with self.assertRaisesRegex(RuntimeError, "^无法读取 Windows DNS 缓存$"):
                dns.lookup_cached_domains({"8.8.8.8"})

    @unittest.skipUnless(os.name == "nt", "requires Windows PowerShell")
    def test_powershell_filters_before_export_and_prefers_original_cname_query(self):
        fixture = r"""
function Get-DnsClientCache {
    function Answer($entry, $data, $type=1, $ttl=30, $status=0, $section=1) {
        [PSCustomObject]@{Entry=$entry; Name='cdn.test'; Data=$data; Type=$type;
                         TimeToLive=$ttl; Status=$status; Section=$section}
    }
    Answer 'origin.test' '8.8.8.8'
    Answer '' '::ffff:8.8.8.8' 28
    Answer 'other.test' '1.1.1.1'
    Answer 'expired.test' '8.8.8.8' 1 0
    Answer 'failed.test' '8.8.8.8' 1 30 1
    Answer 'extra.test' '8.8.8.8' 1 30 0 3
    Answer 'wrong-type.test' '8.8.8.8' 16
}
"""
        with patch.object(dns, "_CACHE_QUERY", fixture + dns._CACHE_QUERY), \
                patch.object(json, "loads", wraps=json.loads) as decode:
            self.assertEqual(dns.lookup_cached_domains({"8.8.8.8"}),
                             {"8.8.8.8": ("cdn.test", "origin.test")})
            self.assertNotIn(b"other.test", decode.call_args.args[0])
