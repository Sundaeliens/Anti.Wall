"""Traffic samples share the route journal read and the existing TUN channel."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
import os
import socket
import unittest
from unittest.mock import Mock, patch

if os.name == "nt":
    from antigravity_node_core import DedicatedCore
    from antigravity_system_core import SystemCore
    from antigravity_tun_core import TunCore
    import antigravity_tun_session as session


@unittest.skipUnless(os.name == "nt", "Windows proxy cores")
class TrafficSampleTests(unittest.TestCase):
    def setUp(self):
        self.core = DedicatedCore(profiles={"订阅甲": "", "订阅乙": ""}, client="codex", port=17899)
        self.meta = dict(inboundPort="17899", inboundName="codex-local", host="test.local",
                         destinationPort=443, processPath="PRIVATE")
        self.node = self.core._keys["订阅甲"] + " | 测试节点"
        self.row = dict(id="live", metadata=self.meta, chains=[self.node, "组"], upload=20, download=50)

    def test_one_read_collects_actual_provider_only_and_preserves_journal(self):
        other = self.core._keys["订阅乙"] + " | 测试节点"
        self.core._request = Mock(return_value=dict(uploadTotal=100, downloadTotal=300, connections=[
            self.row, dict(self.row, id="other", chains=[other], upload=0),
            dict(self.row, id="expired", chains=["f" * 24 + " | 测试节点"]),
            dict(self.row, id="direct", chains=["DIRECT"]),
            dict(self.row, id="reject", chains=["REJECT"]),
            dict(self.row, id="foreign", metadata=dict(self.meta, inboundPort=17897)),
            dict(self.row, id="mismatch", metadata=dict(self.meta, inboundName="other-local")),
        ]))
        routes = self.core.connection_snapshot()
        self.core._request.assert_called_once_with("GET", "/connections", timeout=0.5)
        self.assertEqual(routes["live"], ("test.local", 443, ["组", "订阅甲 / 测试节点"]))
        self.assertIn("direct", routes)
        self.assertNotIn("foreign", routes)
        self.assertEqual(self.core.traffic_sample, dict(up=100, down=300, connections={
            "live": ["订阅甲", 20, 50], "other": ["订阅乙", 0, 50]}))

    def test_bad_or_missing_data_never_replays_a_previous_sample(self):
        self.core._request = Mock(side_effect=[
            dict(uploadTotal=42, downloadTotal=0, connections=None), TimeoutError(),
            dict(uploadTotal=True, downloadTotal=-1, connections=[dict(self.row, upload="1")]),
            dict(connections="invalid"),
        ])
        self.assertEqual(self.core.connection_snapshot(), {})
        self.assertEqual(self.core.traffic_sample, dict(up=42, down=0, connections={}))
        with self.assertRaises(TimeoutError):
            self.core.connection_snapshot()
        self.assertIsNone(self.core.traffic_sample)
        self.assertIn("live", self.core.connection_snapshot())
        self.assertEqual(self.core.traffic_sample, dict(up=None, down=None, connections={}))
        with self.assertRaises(ValueError):
            self.core.connection_snapshot()
        self.assertIsNone(self.core.traffic_sample)

    def test_system_uses_actual_provider_not_rule_label(self):
        core = SystemCore(profiles={"订阅甲": ""})
        core._process_selectors = {"跟随 Codex": "codex"}
        meta = dict(self.meta, inboundName="system-local", inboundPort=core.port)
        tagged = core._keys["订阅甲"] + " | 线路"
        row = dict(self.row, metadata=meta, rule="DomainSuffix", rulePayload="test.local",
                   chains=[tagged, "跟随 Codex"])
        core._request = Mock(return_value=dict(connections=[row, dict(row, id="unmatched", chains=["DIRECT"])]))
        self.assertIn("域名后缀 test.local", core.connection_snapshot()["live"][2])
        self.assertEqual(core.traffic_sample["connections"], {"live": ["订阅甲", 20, 50]})
        self.assertNotIn("owners", core.traffic_sample)

    def test_tun_round_trip_transports_sample_without_an_extra_request(self):
        core = TunCore(profiles={"订阅甲": ""})
        tagged = core._keys["订阅甲"] + " | 线路"
        core._process_selectors = {"跟随 Codex": "codex"}
        row = dict(self.row, metadata=dict(self.meta, type="Tun"),
                   chains=[tagged, "跟随 Codex"], rule="ProcessPathRegex")
        core._request = Mock(side_effect=[dict(uploadTotal=40, downloadTotal=90, connections=[
            row, dict(row, id="local", metadata=self.meta)]), TimeoutError()])
        core.configure = Mock()
        core.mount = Mock()
        core.mounted = True
        core.process = Mock()
        core.process.poll.return_value = None
        session_client = session.TunSession()
        plan = ({}, {}, [], {}, {}, "test")
        gui, worker = socket.socketpair()
        with patch.object(session, "TunCore", return_value=nullcontext(core)), \
                patch.object(session, "_decode_plan", return_value=plan), \
                patch.object(session, "tun_ready", return_value=True), \
                ThreadPoolExecutor(max_workers=1) as executor, worker, gui:
            worker.settimeout(3)
            future = executor.submit(session._run, worker)
            session_client.sock = gui
            session_client._call("configure", timeout=3)
            self.assertEqual(session_client.connection_snapshot(), {
                "live": ["test.local", 443, ["进程规则", "跟随 Codex", "订阅甲 / 线路"]]})
            core._request.assert_called_once()
            self.assertEqual(session_client.traffic_sample, dict(
                up=40, down=90, connections={"live": ["订阅甲", 20, 50]}, owners={"live": "codex"}))
            self.assertNotIn("PRIVATE", str(session_client.traffic_sample))
            with self.assertRaises(RuntimeError):
                session_client.connection_snapshot()
            self.assertIsNone(session_client.traffic_sample)
            session_client._call("stop", timeout=3)
            future.result(timeout=3)
