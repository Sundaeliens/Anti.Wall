import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import call, patch

import antigravity_firewall as fw


SID = "S-1-5-21-101-202-303-1001"
EXE = r"C:\Apps\Test '$();\Codex.exe"


class FirewallBoundaryTests(unittest.TestCase):
    def test_inputs_are_local_program_paths_and_separate_arguments(self):
        self.assertEqual(fw._arguments("set", "codex", SID, [EXE, EXE.upper()]),
                         ["set", "codex", SID, EXE])
        for path in [r"C:codex.exe", r"\\share\codex.exe", r"C:\Apps\..\other.exe",
                     r"C:\Apps\codex.exe:alt.exe", r"C:\Apps\*.exe", r"C:\Apps\codex.cmd"]:
            with self.subTest(path=path), self.assertRaises(ValueError):
                fw._arguments("set", "codex", SID, [path])
        for operation, client, sid, paths in [("set", "codex", SID, []), ("remove", "codex", SID, [EXE]),
                                              ("set", "other", SID, [EXE]), ("set", "codex", "*", [EXE])]:
            with self.assertRaises(ValueError):
                fw._arguments(operation, client, sid, paths)

    @patch.object(fw, "_run", side_effect=(0, 3, 5, 20))
    def test_matches_requires_verified_rule_set(self, run):
        self.assertFalse(fw.guard_matches("codex", ()))
        self.assertTrue(fw.guard_matches("codex", [EXE]))
        self.assertFalse(fw.guard_matches("codex", [EXE]))
        self.assertFalse(fw.guard_matches("codex", [EXE]))
        with self.assertRaisesRegex(RuntimeError, "指纹"):
            fw.guard_matches("codex", [EXE])
        self.assertEqual(run.call_args_list, [call("check", "codex", (EXE,))] * 4)

    @patch.object(fw, "_run", return_value=22)
    def test_cancelled_uac_never_succeeds(self, run):
        with self.assertRaisesRegex(RuntimeError, "取消"):
            fw.sync_guard("claude", [EXE])
        run.assert_called_once_with("set", "claude", [EXE], elevate=True)

    @patch.object(fw, "_run", side_effect=(3, 5, 0, 0, 4))
    def test_cleanup_without_install_paths_or_read_permission(self, run):
        fw.clear_guard("codex")
        fw.clear_guard("claude")
        with self.assertRaises(RuntimeError):
            fw.clear_guard("antigravity")
        self.assertEqual(run.call_args_list, [call("check", "codex"), call("check", "claude"),
                                              call("remove", "claude", elevate=True), call("check", "antigravity"),
                                              call("remove", "antigravity", elevate=True)])

    @unittest.skipUnless(os.name == "nt", "Windows PowerShell and .NET Framework only")
    def test_pinned_bytes_and_literal_arguments_in_real_non_elevated_host(self):
        # Use a harmless managed fixture. Never install/remove machine firewall policy in unit tests.
        compiler = fw._system_exe("../Microsoft.NET/Framework64/v4.0.30319/csc.exe").resolve()
        if not compiler.is_file():
            self.skipTest(".NET Framework C# compiler is unavailable")
        cs = '''class Probe { static int calls; static int Main(string[] a) {
        if (a.Length != 4 || a[0] != "check" || a[1] != "codex" || !a[2].StartsWith("S-1-")
          || a[3] != @"C:\\Apps\\Test '$();\\Codex.exe") return 7;
        return ++calls == 1 ? 0 : 3;
        }}'''
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            src, exe = folder / "GuardTest.cs", folder / "Guard Test.exe"
            src.write_text(cs, encoding="utf-8")
            subprocess.run([str(compiler), "/nologo", "/target:exe", "/out:" + str(exe), str(src)],
                           check=True, cwd=temp, creationflags=subprocess.CREATE_NO_WINDOW)
            digest = hashlib.sha256(exe.read_bytes()).hexdigest()
            with patch.object(fw, "_helper", return_value=(exe, digest)):
                self.addCleanup(fw.close_guard_checks)
                fw.warm_guard_checks()
                started = fw._check_host.process
                self.assertEqual(fw._run("check", "codex", [EXE]), 0)
                self.assertEqual(fw._run("check", "codex", [EXE]), 3)
                self.assertIs(fw._check_host.process, started)
                with self.assertRaises(ValueError):
                    fw._run("set", "codex", [EXE])
                started.kill()
                started.wait(timeout=3)
                self.assertEqual(fw._run("check", "codex", [EXE]), 0)  # Fresh host after its predecessor exited.
                exe.write_bytes(b"Different file substituted after extraction")
                self.assertEqual(fw._run("check", "codex", [EXE]), 20)
                fw.close_guard_checks()
                self.assertIsNone(fw._check_host)


if __name__ == "__main__":
    unittest.main()
