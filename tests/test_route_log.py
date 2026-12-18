import http.client
import json
import os
from pathlib import Path
from socketserver import StreamRequestHandler, ThreadingTCPServer
import tempfile
from threading import Event, Thread
import unittest
from unittest.mock import Mock, call

from antigravity_route_log import LOG_FILENAME, RouteJournal

if os.name == "nt":
    from antigravity_node_core import DedicatedCore
    from antigravity_system_core import SystemCore


class RouteJournalTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.journal = RouteJournal(folder.name)
        self.journal.POLL_SECONDS = 0

    def read_log(self):
        return self.journal.path.read_text(encoding="utf-8")

    def test_connection_id_dedup_and_controller_recovery(self):
        core = Mock(port=17899)
        cores = {"codex": core}
        rows = {"id": ("2001:db8::2", "443", ["Codex pinned exit", "测试订阅 / 节点"])}
        core.connection_snapshot.side_effect = [rows, rows, OSError(), OSError(), rows, {}, rows]
        self.journal.on_connection = Mock()
        for _ in range(7):
            self.journal.poll(cores)
        self.assertEqual(self.journal.on_connection.call_args_list, [
            call("codex", "2001:db8::2", 443, "Codex pinned exit → 测试订阅 / 节点", "codex")] * 2)
        log = self.read_log()
        self.assertEqual(log.count("观察到代理连接"), 2)
        self.assertEqual(log.count("采样失败"), 1)
        self.assertEqual(log.count("采样恢复"), 1)
        self.assertIn("目标=[2001:db8::2]:443", log)
        self.assertIn("实际代理链=Codex pinned exit → 测试订阅 / 节点", log)

    def test_no_credentials_or_unexpected_url_written(self):
        core = Mock(port=17899)
        core.connection_snapshot.return_value = {
            "id": ("api.test/path?token=PRIVATE1", "443", ["https://token=PRIVATE2", "DIRECT"])}
        self.journal.poll({"codex": core})
        self.assertTrue(self.journal.event("codex", "应用节点", port=17899,
                        choice=("https://account.test/PRIVATE3", "token=PRIVATE4")))
        log = self.read_log()
        self.assertIn("目标=未知目标", log)
        self.assertIn("DIRECT", log)
        self.assertNotIn("PRIVATE", log)
        self.assertNotIn("https://", log)
        self.assertEqual(len(log.splitlines()), 2)

    def test_observer_gets_only_valid_targets_and_redacted_routes(self):
        core = Mock(port=18010)
        core.connection_snapshot.return_value = {
            "ok": ("api.test", "8443", ["https://PRIVATE", r"C:\PRIVATE\app.exe", "token=PRIVATE", "出口"]),
            "url": ("api.test/path?token=PRIVATE", "443", ["DIRECT"]),
            "secret": ("sk-PRIVATE123.test", "443", ["DIRECT"]),
            "scoped": ("fe80::1%PRIVATE", "443", ["DIRECT"]),
            "bad": ("bad.test", "443?token=PRIVATE", ["DIRECT"]),
            "range": ("bad.test", 65536, ["DIRECT"]),
        }
        self.journal.on_connection = Mock()
        self.journal.poll({"app-a": core})
        self.journal.on_connection.assert_called_once_with(
            "app-a", "api.test", 8443, "（已隐藏） → （已隐藏） → （已隐藏） → 出口", "app-a")
        self.assertNotIn("PRIVATE", self.read_log())

    def test_observer_and_log_failures_are_independent(self):
        core = Mock(port=17899)
        core.connection_snapshot.return_value = {"a": ("a.test", 443, ["节点"]), "b": ("b.test", 443, ["节点"])}
        self.journal.on_connection = Mock(side_effect=[RuntimeError("PRIVATE"), None])
        self.journal.path.parent.touch()
        self.journal.poll({"codex": core})
        self.assertEqual(self.journal.on_connection.call_count, 2)
        self.journal.path.parent.unlink()
        self.journal.poll({"codex": core})
        self.assertEqual(self.journal.on_connection.call_count, 2)
        self.assertEqual(self.read_log().count("观察到代理连接"), 2)
        self.assertNotIn("PRIVATE", self.read_log())

    def test_tun_session_has_no_port_and_reports_only_known_owners(self):
        core = Mock(spec=["connection_snapshot", "traffic_sample"])
        core.traffic_sample = {"owners": {"a": "claude", "b": r"C:\PRIVATE\app.exe"}}
        rows = {"a": ["a.test", "443", ["进程规则", "跟随 Claude", "节点"]],
                "b": ["b.test", 443, ["默认规则", "DIRECT"]]}
        core.connection_snapshot.side_effect = [RuntimeError(), rows, rows]
        self.journal.on_connection = Mock()
        for _ in range(3):
            self.journal.poll({"tun": core})
        self.assertEqual(self.journal.on_connection.call_args_list, [
            call("tun", "a.test", 443, "进程规则 → 跟随 Claude → 节点", "claude"),
            call("tun", "b.test", 443, "默认规则 → DIRECT", None)])
        self.assertIn("采样恢复", self.read_log())
        self.assertNotIn("本机端口", self.read_log())

    @unittest.skipUnless(os.name == "nt", "requires Windows")
    def test_shared_process_match_without_counters_and_sniffed_host_fallback(self):
        core = SystemCore(profiles={"订阅": ""})
        core._process_selectors = {"跟随 Codex": "codex"}
        meta = dict(inboundName="system-local", inboundPort=core.port, destinationPort="443",
                    processPath=r"C:\PRIVATE\app.exe", host="192.0.2.1", sniffHost="sniff.test")
        row = dict(id="a", metadata=meta, rule="ProcessPathRegex", rulePayload="PRIVATE",
                   chains=[core._keys["订阅"] + " | 节点", "跟随 Codex"])
        core._request = Mock(return_value={"connections": [
            row,
            dict(row, id="b", rule="DomainSuffix", rulePayload="test", metadata=dict(meta, host="real.test")),
            dict(row, id="c", rule="Match", chains=["DIRECT"],
                 metadata=dict(meta, host="", sniffHost="https://PRIVATE", destinationIP="2001:db8::1")),
        ]})
        self.journal.on_connection = Mock()
        self.journal.poll({"system": core})
        core._request.assert_called_once_with("GET", "/connections", timeout=0.5)
        self.assertEqual(core.traffic_sample["connections"], {})
        self.assertEqual(self.journal.on_connection.call_args_list, [
            call("system", "sniff.test", 443, "进程规则 → 跟随 Codex → 订阅 / 节点", "codex"),
            call("system", "real.test", 443, "域名后缀 test → 跟随 Codex → 订阅 / 节点", None),
            call("system", "2001:db8::1", 443, "默认规则 → DIRECT", None)])
        self.assertNotIn("PRIVATE", self.read_log())

    def test_custom_app_names_follow_configuration_and_redaction(self):
        self.journal.set_app_names({"app-a": "编辑器", "app-b": "工具 token=PRIVATE"})
        core = Mock(port=18010)
        core.connection_snapshot.return_value = {"id": ("localhost", 80, ["节点"])}
        self.journal.poll({"app-a": core, "app-b": core})
        self.journal.set_app_names({"app-a": "新名称"})
        self.journal.event("app-a", "已启动")
        self.journal.event("codex", "已启动")
        log = self.read_log()
        self.assertIn(" | 编辑器 | 观察到代理连接", log)
        self.assertIn(" | （已隐藏） | 观察到代理连接", log)
        self.assertIn(" | 新名称 | 已启动", log)
        self.assertIn(" | Codex | 已启动", log)
        self.assertNotIn("PRIVATE", log)

    def test_rotation_and_filesystem_failure(self):
        journal = self.journal
        self.assertEqual(journal.path.name, LOG_FILENAME)
        journal.path.parent.touch()  # Simulate an unusable logs directory.
        self.assertFalse(journal.event("claude", "关闭代理"))
        self.assertIn("无法写入", journal.last_error)
        journal.path.parent.unlink()
        journal.MAX_BYTES = 180
        for i in range(10):
            self.assertTrue(journal.event("claude", f"事件{i}", port=17898, choice=("测试", "节点")))
        self.assertEqual(journal.last_error, "")
        self.assertIn("事件9", self.read_log())
        self.assertEqual({path.name for path in journal.path.parent.iterdir()},
                         {LOG_FILENAME, LOG_FILENAME + ".1", LOG_FILENAME + ".2"})

    @unittest.skipUnless(os.name == "nt", "requires Windows")
    def test_only_own_listener_and_port_are_reported(self):
        key = "a" * 24
        stale = "b" * 24
        core = object.__new__(DedicatedCore)
        core.port, core.client, core._keys = 17899, "codex", {"测试": key}
        meta = {"inboundPort": "17899", "inboundName": "codex-local", "host": "valid.test",
                "destinationPort": "443", "processPath": "PRIVATE1"}
        row = {"metadata": meta, "id": "test", "chains": [key + " | 节点", stale + " | 已改名", "组"],
               "rulePayload": "PRIVATE2"}
        core._request = Mock(return_value={"connections": [
            row, dict(row, id="1", metadata=dict(meta, inboundPort=17898)),
            dict(row, id="2", metadata=dict(meta, inboundName="claude-local"))]})
        self.assertEqual(core.connection_snapshot(), {"test": ("valid.test", "443",
                         ["组", "已改名", "测试 / 节点"])})

    @unittest.skipUnless(os.name == "nt" and (Path(os.environ.get("ProgramFiles", "")) /
                         "Clash Verge/verge-mihomo.exe").is_file(), "requires installed Windows Mihomo")
    def test_actual_route_and_privacy_on_local_mihomo(self):
        active, release = Event(), Event()

        class HeldProxy(StreamRequestHandler):
            def handle(self):
                self.connection.settimeout(3)
                request = self.rfile.readline()
                while self.rfile.readline().strip():
                    pass
                if request.startswith(b"CONNECT "):
                    self.wfile.write(b"HTTP/1.1 200 OK\r\n\r\n")
                active.set()
                release.wait(3)

        with ThreadingTCPServer(("127.0.0.1", 0), HeldProxy) as server:
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                profile = self.journal.path.parent.parent / "fixture.json"
                profile.write_text(json.dumps({"proxies": [{"type": "http", "name": "本机节点",
                    "server": "127.0.0.1", "port": server.server_address[1]}]}), encoding="utf-8")
                with DedicatedCore(client="codex", profiles={"测试": profile}, port=0) as core:
                    core.choose("测试", "本机节点")
                    conn = http.client.HTTPConnection("127.0.0.1", core.port, timeout=3)
                    try:
                        conn.request("GET", "http://127.0.0.1:12345/PRIVATE_PATH?token=PRIVATE_TOKEN",
                                     headers={"Authorization": "Bearer PRIVATE_KEY"})
                        self.assertTrue(active.wait(3))
                        self.journal.poll({"codex": core})
                        self.journal.poll({"codex": core})
                        log = self.read_log()
                        self.assertIn(f"本机端口=127.0.0.1:{core.port}", log)
                        self.assertIn("目标=127.0.0.1:12345", log)
                        self.assertIn("实际代理链=Codex pinned exit → 测试 / 本机节点", log)
                        self.assertEqual(log.count("观察到代理连接"), 1)
                        self.assertNotIn("PRIVATE", log)
                        self.assertNotIn(core._keys["测试"], log)
                    finally:
                        release.set()
                        conn.close()
            finally:
                server.shutdown()
                thread.join(3)
