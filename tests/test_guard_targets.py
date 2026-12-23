import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from antigravity_guard_targets import guard_targets


@unittest.skipUnless(os.name == "nt", "Windows desktop path identities")
class GuardTargetTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.local = Path(folder.name).resolve()
        self.roaming = self.local / "Roaming"
        self.roaming.mkdir()
        env = patch.dict(os.environ, LOCALAPPDATA=str(self.local), APPDATA=str(self.roaming))
        env.start()
        self.addCleanup(env.stop)

    def file(self, path):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
        return path

    def desktop(self, root, name):
        self.file(root / "resources/app.asar")
        return self.file(root / name)

    def test_antigravity_requires_private_language_server(self):
        main = self.desktop(self.local / "Programs/antigravity", "Antigravity.exe")
        with self.assertRaisesRegex(ValueError, "语言服务"):
            guard_targets("antigravity", main)
        server = self.file(main.parent / "resources/bin/language_server.exe")
        self.file(main.parent / "resources/elevate.exe")
        self.assertEqual(guard_targets("antigravity", main), (main, server))
        helper = self.file(main.parent / "resources/bin/agy-desktop-helper.exe")
        self.assertEqual(guard_targets("antigravity", main), (main, server, helper))

    def test_codex_cua_caches_are_scoped_and_reparse_points_fail_closed(self):
        main = self.desktop(self.local / "Programs/Codex", "Codex.exe")
        worker = self.file(main.parent / "resources/codex.exe")
        root = self.local / "OpenAI/Codex/runtimes/cua_node"
        files = ["node.exe", "node_repl.exe",
                 "node_modules/@oai/sky/bin/windows/codex-computer-use.exe",
                 "node_modules/@oai/cua/bin/windows/codex-computer-use.exe",
                 "node_modules/@oai/sky/bin/windows/swift/x64/codex-computer-use-swift.exe"]
        expected = {main, worker}
        for folder in (root / "1234567890abcdef/bin", root / "FEDCBA0987654321/bin",
                       main.parent / "resources/cua_node/bin"):
            expected.update(self.file(folder / name) for name in files)
            self.file(folder / "other/node.exe")
            self.file(folder / "node_modules/@oai/other/bin/windows/codex-computer-use.exe")
        self.file(root / "latest/bin/node_repl.exe")
        self.file(root / "1234567890abcdeg/bin/node_repl.exe")
        self.file(self.local / "Rider/bin/node_repl.exe")
        self.assertEqual(set(guard_targets("codex", main)), expected)
        outside = self.file(self.local / "outside/bin/node_repl.exe")
        subprocess.run([os.environ["COMSPEC"], "/d", "/c", "mklink", "/J", str(root / "0123456789abcdef"),
                        str(outside.parent.parent)], capture_output=True, check=True, timeout=5)
        with self.assertRaisesRegex(ValueError, "重定向"):
            guard_targets("codex", main)

    def test_standalone_codex_collects_dedicated_worker_only(self):
        main = self.desktop(self.local / "Programs/Codex", "Codex.exe")
        worker = self.file(self.local / "OpenAI/Codex/bin/1234567890abcdef/codex.exe")
        self.file(self.local / "Rider/bin/codex.exe")
        self.file(self.local / "OpenAI/Codex/bin/1234567890abcdef/powershell.exe")
        self.file(self.local / "OpenAI/Codex/bin/random/codex.exe")
        self.assertEqual(guard_targets("codex", main), (main, worker))
        worker.unlink()
        with self.assertRaisesRegex(ValueError, "后台"):
            guard_targets("codex", main)

    def test_rejects_shared_or_unrecognised_images(self):
        generic = self.desktop(self.local / "System32", "powershell.exe")
        for client in ("antigravity", "claude", "codex"):
            with self.subTest(client=client), self.assertRaises(ValueError):
                guard_targets(client, generic)
        disguised = self.desktop(self.local / "System32", "Antigravity.exe")
        with self.assertRaises(ValueError):
            guard_targets("antigravity", disguised)

    def test_alias_uses_registered_manifest_executable_and_private_cache(self):
        family = "Claude_pzs8sxrjxfjjc"
        alias = self.file(self.local / "Microsoft/WindowsApps" / family / "claude-desktop.exe")
        package = self.local / "WindowsApps" / "Claude_1_x64__pzs8sxrjxfjjc"
        main = self.desktop(package / "app", "Claude.exe")
        helper = self.file(main.parent / "resources/claude-ssh-proxy.exe")
        worker = self.file(self.local / "Packages" / family /
                           "LocalCache/Roaming/Claude/claude-code/2.1.0/abcdef654321/claude.exe")
        self.file(self.local / ".local/bin/claude.exe")
        manifest = package / "AppxManifest.xml"
        xml = ('<Package xmlns="test"><Applications><Application Executable="app/Claude.exe">'
               '<Extensions><Extension Category="windows.appExecutionAlias">'
               '<AppExecutionAlias><ExecutionAlias Alias="claude-desktop.exe"/></AppExecutionAlias>'
               '</Extension></Extensions></Application></Applications></Package>')
        manifest.write_text(xml, encoding="utf-8")
        with patch("antigravity_guard_targets._native_package_path", return_value=None), \
                patch("antigravity_guard_targets.subprocess.check_output",
                   return_value=json.dumps(str(package)).encode()):
            self.assertEqual(guard_targets("claude", alias), (main, helper, worker))
            self.assertEqual(guard_targets("claude", main), (main, helper, worker))
            with patch("antigravity_guard_targets._native_package_path", return_value=package), \
                    patch("antigravity_guard_targets._registered_packages",
                          side_effect=[{package.name.casefold()}, {"replaced"}]), \
                    patch("antigravity_guard_targets.subprocess.check_output", side_effect=AssertionError):
                self.assertEqual(guard_targets("claude", alias), (main, helper, worker))
                with self.assertRaises(ValueError):
                    guard_targets("claude", alias)
            manifest.write_text(xml.replace("app/Claude.exe", "../shared/powershell.exe"), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "桌面包"):
                guard_targets("claude", alias)

    def test_fails_closed_on_redirected_worker_directory(self):
        main = self.desktop(self.local / "Programs/antigravity", "Antigravity.exe")
        target = self.file(self.local / "unrelated/language_server.exe")
        joined = main.parent / "resources/bin"
        subprocess.run([os.environ["COMSPEC"], "/d", "/c", "mklink", "/J", str(joined),
                        str(target.parent)], capture_output=True, check=True)
        with self.assertRaisesRegex(ValueError, "重定向"):
            guard_targets("antigravity", main)


if __name__ == "__main__":
    unittest.main()
