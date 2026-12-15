"""Test path scoping without enabling a TUN device or installing firewall rules."""

from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from antigravity_tun_rules import collect_process_paths, process_rules


def direct(client, fallback):
    return "DIRECT"


PACKAGE = r"D:\Program Files\WindowsApps\OpenAI.Codex_26.12.1.0_x64__2p2nqsd0c76g0\app\ChatGPT.exe"
WORKER = r"C:\Users\Me\AppData\Local\OpenAI\Codex\bin\0123456789abcdef\codex.exe"
CLAUDE = r"C:\Users\Me\AppData\Roaming\Claude\claude-code\2.1.7\abcde1234567\claude.exe"
DESKTOP = r"C:\Users\Me\AppData\Local\AnthropicClaude\app-1.2.3\Claude.exe"
COMMA = r"D:\My (files),REJECT\app+1.exe"
RUNTIME = r"C:\Users\Me\AppData\Local\OpenAI\Codex\runtimes\cua_node\0123456789abcdef\bin"


class ProcessRuleTests(unittest.TestCase):
    def test_private_cua_hash_boundary_and_first_run(self):
        for suffix in [r"node_repl.exe", r"node.exe",
                       r"node_modules\@oai\sky\bin\windows\codex-computer-use.exe",
                       r"node_modules\@oai\sky\bin\windows\swift\x64\codex-computer-use-swift.exe"]:
            current = RUNTIME + "\\" + suffix
            future = current.replace("0123456789abcdef", "9876543210FEDCBA")
            with self.subTest(suffix=suffix), patch.dict(os.environ, LOCALAPPDATA=r"C:\Users\Me\AppData\Local"):
                rule, = process_rules({"codex": [current, future]}, direct)
                kind, pattern, target = rule.split(",")
                self.assertEqual((kind, target), ("PROCESS-PATH-REGEX", "DIRECT"))
                self.assertRegex(future, pattern)
                for bad in ("latest", "0123456789abcde", "0"*17, "z"*16, r"dir\extra"):
                    self.assertNotRegex(current.replace("0123456789abcdef", bad), pattern)
                self.assertNotRegex(current.replace("Me", "Others"), pattern)
                self.assertNotRegex(current.replace("cua_node", "other"), pattern)
                self.assertNotRegex(current + ".bak.exe", pattern)
                static = PACKAGE.rsplit("\\", 1)[0] + "\\resources\\cua_node\\bin\\" + suffix
                cold = process_rules({"codex": [PACKAGE, static]}, direct)
                self.assertIn(rule, cold)
                self.assertEqual(process_rules({"codex": [PACKAGE, static, current]}, direct), cold)
                with self.assertRaisesRegex(ValueError, "重叠"):
                    process_rules({"codex": [PACKAGE, static], "app-other": [future]}, direct)

    @unittest.skipUnless(os.name == "nt", "Windows paths")
    def test_system_skips_conflicts_without_dropping_other_apps(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            x, y = base / "X.exe", base / "Y.exe"
            x.touch()
            y.touch()
            routes = Mock()
            files = {"app-1": x, "app-2": y, "app-3": x, "app-4": None}
            routes.states.return_value = {client: {"enabled": True} for client in files}
            routes.app_path.side_effect = files.__getitem__
            error = Mock()
            self.assertEqual(collect_process_paths(routes, on_error=error), {"app-2": [str(y)]})
            self.assertEqual({a.args[0] for a in error.call_args_list}, {"app-1", "app-3", "app-4"})
            with self.assertRaises(ValueError):
                collect_process_paths(routes)

    def test_version_matches_only_the_install_and_private_worker(self):
        paths = {"codex": [PACKAGE, WORKER], "claude": [CLAUDE, DESKTOP]}
        rules = process_rules(paths, direct)
        self.assertEqual(len(rules), 4)
        cases = [
            (PACKAGE, "26.12.1.0", "27.1.0.0", "2p2nqsd0c76g0"),
            (WORKER, "0123456789abcdef", "9988776655443322", "OpenAI"),
            (CLAUDE, "2.1.7", "2.2.1-beta", "claude-code"),
            (DESKTOP, "1.2.3", "1.3.0", "AnthropicClaude"),
        ]
        for rule, (path, old, new, boundary) in zip(rules, cases):
            kind, pattern, target = rule.split(",")
            self.assertEqual((kind, target), ("PROCESS-PATH-REGEX", "DIRECT"))
            self.assertRegex(path.upper(), pattern)
            self.assertRegex(path.replace(old, new), pattern)
            self.assertNotRegex(path.replace(boundary, "other"), pattern)
            self.assertNotRegex(path + ".other.exe", pattern)
            self.assertNotRegex(path.replace(old, r"123\other"), pattern)

    def test_malicious_paths_do_not_change_directive_structure(self):
        rule, = process_rules({"app-a": [COMMA]}, direct)
        kind, pattern, target = rule.split(",")
        self.assertEqual((kind, target), ("PROCESS-PATH-REGEX", "DIRECT"))
        self.assertRegex(COMMA, pattern)
        self.assertNotRegex(COMMA.replace("app+1", "appp1"), pattern)
        for path in [r"C:\Windows\System32\cmd.exe", r"D:\apps\svchost.exe",
                     r"D:\apps\AntiWall.Core.exe", r"\\server\share\app.exe", "relative.exe",
                     r"D:\dir\..\app.exe", r"D:\dir\file:ads.exe", "C:\\Apps\\a\n.exe"]:
            with self.subTest(path=path), self.assertRaises(ValueError):
                process_rules({"app-a": [path]}, direct)

    def test_dedup_and_ambiguous_ownership(self):
        path = r"C:\Apps\Tool.exe"
        self.assertEqual(process_rules({"app-a": [path, path.lower()]}, direct),
                         [f"PROCESS-PATH,{path},DIRECT"])
        newer = WORKER.replace("0123456789abcdef", "9988776655443322")
        self.assertEqual(len(process_rules({"codex": [WORKER, newer]}, direct)), 1)
        with self.assertRaisesRegex(ValueError, "多个应用"):
            process_rules({"app-a": [path], "app-b": [path.upper()]}, direct)
        with self.assertRaisesRegex(ValueError, "重叠"):
            process_rules({"codex": [WORKER], "app-b": [newer]}, direct)

    @unittest.skipUnless(os.name == "nt", "Windows paths")
    def test_enabled_apps_include_verified_language_server_and_exact_custom_image(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            main = root / "Antigravity/Antigravity.exe"
            worker = root / "Antigravity/resources/bin/language_server.exe"
            worker.parent.mkdir(parents=True)
            custom = root / "Tool.exe"
            for file in (main, worker, root / "Antigravity/resources/app.asar", custom):
                file.touch()
            routes = Mock()
            routes.states.return_value = {"antigravity": {"enabled": True},
                                          "app-a": {"enabled": True}, "codex": {"enabled": False}}
            routes.app_path.side_effect = {"antigravity": main, "app-a": custom}.__getitem__
            with patch.dict(os.environ, LOCALAPPDATA=str(root)):
                mapping = collect_process_paths(routes)
            self.assertEqual(mapping, {"antigravity": [str(main), str(worker)], "app-a": [str(custom)]})
            rules = process_rules(mapping, lambda key, fallback: {"antigravity": "Special"}.get(key, fallback))
            self.assertEqual(rules, [f"PROCESS-PATH,{main},Special", f"PROCESS-PATH,{worker},Special",
                                     f"PROCESS-PATH,{custom},REJECT"])
            routes.app_path.side_effect = lambda client: None
            with self.assertRaisesRegex(ValueError, "Antigravity"):
                collect_process_paths(routes)


@unittest.skipUnless(os.name == "nt", "Windows Mihomo")
class ProcessRuleCoreTests(unittest.TestCase):
    def test_portable_mihomo_accepts_rules_and_matches_calling_process(self):
        from antigravity_system_core import SystemCore
        if __package__:
            from .test_core_coexistence import local_node
        else:
            from test_core_coexistence import local_node

        folder = Path(__file__).resolve().parents[1] / "Antigravity便携版/core"
        if not (folder / "mihomo.exe").is_file():
            self.skipTest("requires portable core")
        rules = process_rules({"codex": [PACKAGE, WORKER, RUNTIME + r"\node_repl.exe"], "claude": [CLAUDE, DESKTOP],
                               "app-a": [COMMA]}, direct)
        with tempfile.TemporaryDirectory() as temp:
            subprocess.run([str(folder / "mihomo.exe"), "-d", temp, "-t", "-f", "-"],
                           input=json.dumps({"rules": rules + ["MATCH,REJECT"]}).encode(),
                           capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW, check=True, timeout=10)

        # HTTP loopback only. Never create a TUN, never contact a remote server.
        with patch("antigravity_node_core.core_dir", return_value=folder), local_node("ok") as node, \
                SystemCore(profiles={}, port=0) as core:
            exe = sys.executable.upper()
            for directive, expected in [
                    (process_rules({"app-a": [exe]}, direct)[0], 200),
                    ("PROCESS-PATH-REGEX,(?i)^" + re.escape(exe).replace(",", r"\x2c") + "$,DIRECT", 200),
                    ("PROCESS-PATH,C:\\Unrelated\\" + Path(exe).name + ",DIRECT", 502)]:
                config = json.loads(core._config({}))
                config["rules"] = [directive, "MATCH,REJECT"]
                config["find-process-mode"] = "strict"
                core._request("PUT", "/configs?force=true", {"payload": json.dumps(config)})
                with closing(http.client.HTTPConnection("127.0.0.1", core.port, timeout=3)) as conn:
                    conn.request("GET", f"http://127.0.0.1:{node['port']}/probe")
                    response = conn.getresponse()
                    self.assertEqual(response.status, expected)
                    response.read()
