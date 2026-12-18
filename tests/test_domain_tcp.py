import ipaddress
from pathlib import Path
import unittest
from unittest.mock import Mock, call

from antigravity_connection_watch import ConnectionWatch


class PublicPeerTests(unittest.TestCase):
    def setUp(self):
        self.watch = ConnectionWatch()
        self.api = self.watch._api = Mock()
        self.journal = Mock()
        self.report = Mock()
        self.path = Path("C:/Apps/Editor.exe")
        self.paths = {"editor": self.path}
        self.ports = {"editor": 18001}
        self.rows = {10: (1, "Editor.exe"), 11: (10, "worker.exe"), 12: (1, "editor.exe")}
        self.born = {10: 100, 11: 110, 12: 120}
        self.api.processes.return_value = self.rows
        self.api.pin.side_effect = lambda pid, handles: self.born.get(pid)
        self.api.matches_image.side_effect = lambda pid, client, path, family: pid == 10 and path == self.path
        self.public = (11, ipaddress.ip_address("8.8.8.8"), 443)
        self.endpoints = {self.public}
        self.peers = {}

        def connections(owners, proxies, peers):
            peers.update(self.peers)
            return {endpoint for endpoint in self.endpoints if endpoint[0] in owners}

        self.api.connections.side_effect = connections

    def sample(self, active=None):
        self.watch._next_poll = 0
        self.watch.poll(self.journal, self.ports, active_paths=active or {}, core_pids={"editor": 50},
                        monitor_paths=self.paths, on_public=self.report)

    def test_passive_failure_and_recovery_are_visible_without_route_alerts(self):
        self.api.processes.side_effect = OSError("private")
        self.sample()
        self.assertIn("采样失败", self.watch.monitor_error)
        self.assertNotIn("private", self.watch.monitor_error)
        self.api.processes.side_effect = None
        self.sample()
        self.assertEqual(self.watch.monitor_error, "")
        self.journal.event.assert_not_called()

    def test_passive_observation_is_limited_to_verified_processes_and_public_peers(self):
        self.rows.update({13: (10, "older.exe"), 14: (10, "inaccessible.exe"),
                          50: (1, "AntiWall.Core.exe"), 51: (1, "Clash.exe")})
        self.born[13] = 90
        self.endpoints.update((pid, ipaddress.ip_address("1.1.1.1"), 80) for pid in (12, 13, 14))
        self.endpoints.update((10, ipaddress.ip_address(addr), 443) for addr in (
            "127.0.0.1", "::1", "10.0.0.1", "172.16.1.2", "192.168.1.2", "100.64.1.2", "198.18.0.1",
            "169.254.1.2", "fc00::1", "fe80::1", "fec0::1", "ff02::1", "224.0.0.1"))
        self.endpoints.add((10, ipaddress.ip_address("2001:4860:4860:0:0:0:0:8888"), 8443))
        for port, peer in ((18001, 50), (7897, 51)):
            endpoint = (11, ipaddress.ip_address("127.0.0.1"), port)
            self.endpoints.add(endpoint)
            self.peers[endpoint] = peer
        self.sample()
        self.assertEqual(set(self.api.connections.call_args.args[0]), {10, 11})
        self.assertEqual(self.report.call_args_list, [
            call("editor", "2001:4860:4860::8888", 8443, "Editor.exe", 10),
            call("editor", "8.8.8.8", 443, "worker.exe", 11)])
        self.assertFalse(self.watch.connected)
        self.assertFalse(self.watch.alerts(tun_active=False))
        self.assertFalse(self.watch.snapshot(tun_active=True, recovery={}))
        self.assertFalse(self.watch._known)
        self.rows.clear()
        self.sample()
        self.journal.event.assert_not_called()

    def test_long_lived_peer_survives_listener_toggles_and_sampling_gaps(self):
        self.sample()
        self.sample(self.paths)
        self.assertEqual(self.watch.public_tcp, {"editor"})
        self.assertEqual([event.args[1] for event in self.journal.event.call_args_list],
                         ["检测到独立启动的客户端进程", "观察到非回环 TCP"])
        self.sample()
        self.assertFalse(self.watch.public_tcp)
        self.api.processes.side_effect = OSError("failed")
        self.journal.reset_mock()
        self.sample()
        self.api.processes.side_effect = None
        self.sample()
        self.journal.event.assert_not_called()
        self.report.assert_called_once_with("editor", "8.8.8.8", 443, "worker.exe", 11)
        self.endpoints.clear()
        self.sample()
        self.endpoints.add(self.public)
        self.sample()
        self.assertEqual(self.report.call_count, 2)

    def test_surviving_child_requires_original_identity_and_current_configuration(self):
        self.sample()
        del self.rows[10]
        self.endpoints.add((11, ipaddress.ip_address("8.8.8.8"), 8443))
        self.sample()
        self.assertEqual(self.report.call_count, 2)
        self.born[11] += 100
        self.endpoints.add((11, ipaddress.ip_address("8.8.4.4"), 443))
        self.sample()
        self.assertEqual(self.report.call_count, 2)
        self.rows[10] = (1, "Editor.exe")
        self.endpoints = {self.public}
        self.sample()
        self.assertEqual(self.report.call_count, 3)
        self.paths["editor"] = Path("C:/New/Editor.exe")
        self.endpoints.add((11, ipaddress.ip_address("1.1.1.1"), 443))
        self.sample()
        self.assertEqual(self.report.call_count, 3)

    def test_nested_app_has_its_own_domain_without_changing_route_owner(self):
        self.paths["worker"] = Path("C:/Tools/worker.exe")
        self.ports["worker"] = 18002
        self.api.matches_image.side_effect = lambda pid, *_: pid in (10, 11)
        self.sample({"editor": self.path})
        self.report.assert_called_once_with("worker", "8.8.8.8", 443, "worker.exe", 11)
        self.assertEqual(self.watch.public_tcp, {"editor"})
        self.assertEqual(self.watch._known[11][0], "editor")
        self.assertEqual(self.api.processes.call_count, 1)
        self.assertEqual(self.api.connections.call_count, 1)
        self.assertEqual(self.api.matches_image.call_count, 3)  # Two Editor images and one worker.

    def test_tracked_launch_without_path_and_failing_report_do_not_break_proxy(self):
        process = Mock(pid=10, _handle=99)
        process.poll.return_value = None
        self.api.born.return_value = self.born[10]
        self.watch.track("editor", process)
        self.paths["editor"] = None
        self.report.side_effect = OSError("unavailable")
        own = (11, ipaddress.ip_address("127.0.0.1"), 18001)
        self.endpoints.add(own)
        self.peers[own] = 50
        self.sample(self.paths)
        self.report.assert_called_once_with("editor", "8.8.8.8", 443, "worker.exe", 11)
        self.assertEqual(self.watch.connected, {"editor"})
        self.assertEqual(self.watch.public_tcp, {"editor"})
        self.assertFalse(self.watch.snapshot(tun_active=False, recovery={})["editor"].sampling_failed)
        self.paths.clear()
        self.endpoints.add((11, ipaddress.ip_address("8.8.4.4"), 80))
        self.sample({"editor": None})
        self.assertEqual(self.report.call_count, 1)


if __name__ == "__main__":
    unittest.main()
