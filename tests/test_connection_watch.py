from contextlib import ExitStack
import ipaddress
import os
from pathlib import Path
import socket
import subprocess
import sys
import unittest
from unittest.mock import Mock

from antigravity_connection_watch import ConnectionWatch, RouteAlert, _WindowsTables, _owners


class ProcessOwnershipTests(unittest.TestCase):
    def test_children_only_inherit_from_a_verified_live_identity(self):
        rows = {11: (0, "gui"), 12: (11, "helper"), 13: (12, "plugin"),
                14: (11, "child_of_old_pid"), 15: (11, "inaccessible")}
        times = {11: 100, 12: 101, 13: 102, 14: 12}
        self.assertEqual(_owners(rows, {11: ("codex", 100)}, times.get),
                         {11: ("codex", 100), 12: ("codex", 101), 13: ("codex", 102)})
        self.assertEqual(_owners(rows, {11: ("codex", 99)}, times.get), {})
        self.assertEqual(_owners(rows, {12: ("codex", 101)}, times.get),
                         {12: ("codex", 101), 13: ("codex", 102)})

    def test_other_tracked_roots_keep_their_identity(self):
        rows = {11: (1, "first"), 12: (11, "second"), 13: (12, "helper")}
        self.assertEqual(_owners(rows, {11: ("codex", 1), 12: ("claude", 2)},
                                 {11: 1, 12: 2, 13: 3}.get)[13], ("claude", 3))


class WatchTests(unittest.TestCase):
    def setUp(self):
        self.watch = ConnectionWatch()
        self.api = self.watch._api = Mock()
        self.process = Mock(pid=10, _handle=20)
        self.process.poll.return_value = None
        self.watch.track("codex", self.process)
        self.api.processes.return_value = {10: (0, "gui.exe"), 11: (10, "helper.exe")}
        self.api.born.return_value = 90
        self.api.pin.side_effect = lambda pid, _: {10: 90, 11: 91}.get(pid)
        self.api.connections.return_value = set()
        self.ports = {"codex": 17899}
        self.journal = Mock()
        self.journal.event.return_value = True

    def sample(self, active_paths=None, core_pids=None):
        self.watch._next_poll = 0
        self.watch.poll(self.journal, self.ports, active_paths=active_paths, core_pids=core_pids)

    def test_snapshot_history_is_scoped_to_an_active_listener_and_choice(self):
        own = (10, ipaddress.ip_address("127.0.0.1"), 17899)
        endpoints = set()

        def connections(owners, proxies, peers):
            peers[own] = 50
            return endpoints

        def poll(node="a", pid=50, enabled=True):
            self.watch.poll(self.journal, self.ports, active_paths={"codex": None} if enabled else {},
                            core_pids={"codex": pid}, choices={"codex": ("sub", node)})
            return self.watch.snapshot(tun_active=False, recovery={}).get("codex")

        self.api.connections.side_effect = connections
        self.assertIsNone(poll().last_connected)
        endpoints.add(own)
        self.watch._next_poll = 0
        connected = poll()
        self.assertTrue(connected.connected)
        self.assertIsNotNone(connected.last_connected)
        endpoints.clear()
        self.watch._next_poll = 0
        self.assertEqual(poll(), connected._replace(connected=False))
        self.api.processes.side_effect = OSError("failed")
        self.journal.event.return_value = False
        self.watch._next_poll = 0
        self.assertEqual(poll(), connected._replace(connected=False, sampling_failed=True))
        self.api.processes.side_effect = None
        self.assertIsNone(poll("b").last_connected)
        endpoints.add(own)
        self.assertTrue(poll().connected)
        endpoints.clear()
        self.assertIsNone(poll(pid=51).last_connected)
        endpoints.add(own)
        self.assertTrue(poll().connected)
        self.assertIsNone(poll(enabled=False))
        endpoints.clear()
        self.assertIsNone(poll().last_connected)

    def test_unwatching_a_running_install_is_not_a_process_exit(self):
        self.process.poll.return_value = 0
        self.api.matches_image.return_value = True
        self.sample({"codex": Path("C:/Test/gui.exe")})
        self.journal.reset_mock()
        self.sample({})
        self.assertIn("停止监测", self.journal.event.call_args.args[1])
        self.assertNotIn("退出", str(self.journal.mock_calls))

    def test_external_tools_stay_visible_but_do_not_override_primary_alert(self):
        own = (10, ipaddress.ip_address("127.0.0.1"), 17899)
        remote = ipaddress.ip_address("8.8.8.8")
        endpoints = {own, (11, remote, 443)}
        def connections(owners, proxies, peers):
            peers[own] = 50
            return endpoints
        self.api.connections.side_effect = connections
        self.api.processes.return_value[11] = (10, "Unity.exe")
        self.sample({"codex": None}, {"codex": 50})
        info = self.watch.snapshot(tun_active=False, recovery={})["codex"]
        self.assertEqual(info.alert, RouteAlert("子进程外联", True))
        self.assertTrue(info.connected)
        self.assertIn("Unity.exe", info.children[0])
        self.assertIn("外部子进程", str(self.journal.mock_calls))
        endpoints.add((10, remote, 443))
        self.sample({"codex": None}, {"codex": 50})
        self.assertEqual(self.watch.alerts(tun_active=False)["codex"], RouteAlert("主程序外联"))
        self.assertTrue(self.watch.alerts(tun_active=True)["codex"].check_only)

    def test_bundled_backend_is_not_downgraded_to_external_tool(self):
        self.api.processes.return_value[11] = (10, "node_repl.exe")
        self.api.process_path.return_value = Path("C:/Test/resources/cua_node/bin/node_repl.exe")
        self.api.connections.return_value = {(11, ipaddress.ip_address("8.8.8.8"), 443)}
        self.sample({"codex": Path("C:/Test/gui.exe")})
        self.assertEqual(self.watch.alerts(tun_active=False)["codex"], RouteAlert("内置组件外联"))

    def test_parallel_public_and_other_proxy_routes_clear_independently(self):
        loop = ipaddress.ip_address("127.0.0.1")
        own, other = (10, loop, 17899), (11, loop, 17896)
        remote = (11, ipaddress.ip_address("8.8.8.8"), 443)
        remote6 = (11, ipaddress.ip_address("2001:4860:4860::8888"), 443)
        self.api.processes.return_value.update({50: (1, "AntiWall.Core.exe"), 51: (1, "AntiWall.Core.exe")})
        endpoints = {own, other, remote, remote6}

        def connections(owners, proxies, peers):
            peers.update({own: 50, other: 51})
            return endpoints

        self.api.connections.side_effect = connections
        self.sample({"codex": None}, {"codex": 50})
        self.sample({"codex": None}, {"codex": 50})
        self.assertEqual(self.watch.connected, {"codex"})
        self.assertEqual(self.watch.alerts(tun_active=False), {"codex": RouteAlert("其他代理 + 公网")})
        self.assertEqual(self.journal.event.call_count, 4)
        for event in self.journal.event.call_args_list:
            if event.args[1] == "进程连接专用端口":
                self.assertEqual(event.kwargs["port"], 17899)
            else:
                self.assertIsNone(event.kwargs["port"])
                self.assertIn("期望专用端口=127.0.0.1:17899", event.kwargs["detail"])
        endpoints.remove(other)
        endpoints.remove(remote)
        self.sample()
        self.assertEqual(self.journal.event.call_args.args[1], "当前未再观察到其他本地代理连接")
        self.assertEqual(self.watch.alerts(tun_active=False), {"codex": RouteAlert("发现公网 TCP")})
        self.assertTrue(self.watch.alerts(tun_active=True)["codex"].check_only)
        self.assertIn("TUN", self.watch.alerts(tun_active=True)["codex"].text)
        endpoints.remove(remote6)
        self.sample()
        self.assertEqual(self.journal.event.call_args.args[1], "当前未再观察到公网 TCP 连接")
        self.assertEqual(self.watch.alerts(tun_active=False), {})
        self.assertEqual(self.watch.connected, {"codex"})

    def test_system_process_routing_is_not_in_itself_a_wrong_exit(self):
        loop = ipaddress.ip_address("127.0.0.1")
        shared, other = (10, loop, 17896), (11, loop, 7897)
        self.api.processes.return_value.update({51: (1, "AntiWall.Core.exe"), 52: (1, "Clash.exe")})
        endpoints = {shared}

        def connections(owners, proxies, peers):
            peers.update({shared: 51, other: 52})
            return endpoints

        self.api.connections.side_effect = connections
        self.sample({"codex": None}, {"codex": 50, "system": 53})
        self.assertFalse(self.watch.alerts(tun_active=False)["codex"].check_only)
        self.sample({"codex": None}, {"codex": 50, "system": 51})
        self.assertTrue(self.watch.alerts(tun_active=False)["codex"].check_only)
        endpoints.add(other)
        self.sample({"codex": None}, {"codex": 50, "system": 51})
        self.assertEqual(self.watch.alerts(tun_active=False)["codex"], RouteAlert("多个本地代理"))

    def test_lan_and_unverified_local_ipc_do_not_trigger_public_alerts(self):
        self.api.connections.return_value = {
            (11, ipaddress.ip_address(addr), 443) for addr in (
                "127.0.0.1", "::1", "10.0.1.1", "172.16.1.1", "192.168.0.1", "169.254.1.2",
                "100.64.0.1", "198.18.0.1", "fc00::1", "fe80::2", "fec0::1", "ff02::1")
        }
        self.sample()
        self.assertEqual(self.watch.alerts(tun_active=False), {})
        self.api.connections.return_value.add((11, ipaddress.ip_address("8.8.8.8"), 443))
        self.sample(active_paths={})
        self.assertEqual(self.watch.alerts(tun_active=False), {})

    def test_detail_and_sampling_gaps(self):
        own = (10, ipaddress.ip_address("127.0.0.1"), 17899)
        self.api.processes.return_value[50] = (1, "AntiWall.Core.exe")
        endpoints = {
            own,
            (10, ipaddress.ip_address("127.0.0.1"), 12345),
            (11, ipaddress.ip_address("2001:db8::4"), 443),
        }
        def connections(owners, proxy_pids, peers):
            if own in endpoints:
                peers[own] = 50
            return endpoints
        self.api.connections.side_effect = connections
        self.sample()
        self.sample()
        self.assertEqual(self.journal.event.call_count, 2)
        remote = next(c for c in self.journal.event.call_args_list if c.args[1] == "观察到非回环 TCP")
        self.assertIn("进程=helper.exe PID=11 对端=[2001:db8::4]:443", remote.kwargs["detail"])
        self.process.poll.return_value = 0
        self.api.processes.return_value = {11: (10, "helper.exe")}
        endpoints.clear()
        endpoints.add((11, ipaddress.ip_address("192.0.2.10"), 443))
        self.sample()
        self.assertEqual(self.journal.event.call_count, 4)
        self.assertIn("从 Anti.Wall 启动的进程已退出", [call.args[1] for call in self.journal.event.call_args_list])
        self.api.pin.side_effect = lambda pid, _: 999  # PID 11 now belongs to an unrelated process.
        self.sample()
        self.assertFalse(self.watch._known)
        self.assertFalse(self.watch._seen)

    def test_external_restart_and_actual_clash_peer(self):
        self.sample()
        self.process.poll.return_value = 0
        loop = ipaddress.ip_address("127.0.0.1")
        path = Path(r"C:\Test\Antigravity\Antigravity.exe")
        self.ports = {"antigravity": 17897}
        paths = {"antigravity": path}
        rows = {21: (1, "Antigravity.exe"), 22: (21, "language_server.exe"),
                23: (1, "Antigravity.exe"), 24: (1, "verge-mihomo.exe")}
        self.api.processes.return_value = rows
        self.api.pin.side_effect = lambda pid, _: 100 + pid
        self.api.matches_image.side_effect = lambda pid, *args: pid == 21
        endpoints = {(22, loop, 8123), (22, loop, 7897), (22, loop, 9888)}

        def connections(owners, proxies, peers):
            self.assertNotIn(23, owners)  # Unrelated executable with the same name.
            self.assertIn(24, proxies)
            peers[(22, loop, 8123)] = 24
            return endpoints

        self.api.connections.side_effect = connections
        self.sample(paths)
        self.sample(paths)
        events = self.journal.event.call_args_list
        self.assertEqual([c.args[1] for c in events].count("检测到独立启动的客户端进程"), 1)
        other = [c for c in events if c.args[1] == "进程连接其他本地代理"]
        self.assertEqual(len(other), 1)
        self.assertIn("对端=127.0.0.1:8123", other[0].kwargs["detail"])
        self.assertEqual(self.watch.other_proxies, {"antigravity": "Clash :8123"})
        endpoints.clear()
        self.sample(paths)
        self.assertEqual(self.watch.other_proxies, {})
        self.assertEqual(self.journal.event.call_args.args[1], "当前未再观察到其他本地代理连接")

    def test_switching_off_and_sampling_errors_clear_last_proxy(self):
        self.watch.other_proxies = {"codex": "Clash :7897"}
        self.watch.connected = {"codex"}
        self.watch.public_tcp = {"codex"}
        self.watch.poll(self.journal, self.ports, active_paths={})
        self.assertEqual(self.watch.other_proxies, {})
        self.assertEqual(self.watch.public_tcp, set())
        self.assertEqual(self.watch.connected, set())
        self.watch.other_proxies = {"codex": "Clash :7897"}
        self.watch.connected = {"codex"}
        self.watch.public_tcp = {"codex"}
        self.api.processes.side_effect = OSError("failed")
        self.sample({"codex": Path("C:/Apps/Codex.exe")})
        self.assertEqual(self.watch.other_proxies, {})
        self.assertEqual(self.watch.public_tcp, set())
        self.assertEqual(self.watch.connected, set())

    def test_nested_custom_app_overrides_previous_inherited_identity(self):
        loop = ipaddress.ip_address("127.0.0.1")
        rows = self.api.processes.return_value
        rows.update({12: (11, "nested.exe"), 13: (12, "agent.exe"),
                     14: (1, "nested.exe"), 50: (1, "AntiWall.Core.exe"),
                     51: (1, "AntiWall.Core.exe")})
        self.api.pin.side_effect = lambda pid, _: 80 + pid
        self.api.matches_image.side_effect = lambda pid, *_: pid == 12
        self.sample({"codex": None})
        self.assertEqual(self.watch._known[13][0], "codex")
        self.ports["editor"] = 18010
        endpoints = {(13, loop, 18010), (11, loop, 17899)}
        def connections(owners, _, peers):
            self.assertNotIn(14, owners)
            peers[(13, loop, 18010)] = 50
            # Connection to 17899 alone (including a SYN or a foreign listener)
            # does not prove that the Codex core owns the reverse endpoint.
            return endpoints
        self.api.connections.side_effect = connections
        paths = {"codex": None, "editor": Path("C:/Tools/nested.exe")}
        self.sample(paths, {"editor": 50, "codex": 51})
        self.assertEqual(self.watch._known[13][0], "editor")
        self.assertEqual(self.watch.connected, {"editor"})
        self.assertFalse(self.watch.other_proxies)
        self.sample(paths, {"editor": 51, "codex": 50})
        self.assertFalse(self.watch.connected)
        self.assertEqual(self.watch.other_proxies, {"editor": "Anti.Wall :18010"})
        self.ports.pop("editor")
        self.sample({"codex": None})
        self.assertNotIn("editor", self.watch.other_proxies)
        self.assertEqual(self.watch._known[13][0], "codex")

    def test_failed_sampling_is_logged_once_then_recovery(self):
        self.api.processes.side_effect = PermissionError(5, "denied")
        self.sample()
        self.sample()
        self.assertEqual(self.journal.event.call_count, 1)
        self.api.processes.side_effect = None
        self.api.connections.return_value = []
        self.sample()
        self.assertEqual(self.journal.event.call_args.args[1], "进程 TCP 采样恢复")

    @unittest.skipUnless(os.name == "nt", "Windows IP Helper and Toolhelp APIs")
    def test_native_launched_child_to_own_loopback_server(self):
        # The test never leaves the machine or modifies firewall/proxy settings.
        program = (
            "import socket,sys\n"
            "from contextlib import ExitStack\n"
            "with ExitStack() as stack:\n"
            " for host,port in zip(sys.argv[1::2],sys.argv[2::2]):\n"
            "  stack.enter_context(socket.create_connection((host,int(port)),timeout=5))\n"
            " sys.stdin.buffer.read(1)\n"
        )
        with ExitStack() as stack:
            listeners = []
            for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
                listener = stack.enter_context(socket.socket(family, socket.SOCK_STREAM))
                listener.bind((host, 0))
                listener.listen(1)
                listener.settimeout(8)
                listeners.append((host, listener.getsockname()[1], listener))
            args = [value for host, port, _ in listeners for value in (host, str(port))]
            process = stack.enter_context(subprocess.Popen([sys.executable, "-c", program, *args],
                                                          stdin=subprocess.PIPE))
            try:
                for _, _, listener in listeners:
                    stack.enter_context(listener.accept()[0])
                api = _WindowsTables()
                endpoints = api.connections({process.pid})
                for host, port, _ in listeners:
                    self.assertIn((process.pid, ipaddress.ip_address(host), port), endpoints)
                # Identify our own listeners on their real dynamic ports, by matching
                # each reverse socket entry to the current process.
                peers = {}
                api.connections({process.pid}, {os.getpid()}, peers)
                reversed_peers = {}
                api.connections({os.getpid()}, {process.pid}, reversed_peers)
                self.assertNotIn(process.pid, reversed_peers.values())
                for host, port, _ in listeners:
                    self.assertEqual(peers[(process.pid, ipaddress.ip_address(host), port)], os.getpid())
                self.assertTrue(api.matches_image(process.pid, "codex", Path(sys.executable), None))
                self.assertFalse(api.matches_image(process.pid, "codex", Path("C:/Elsewhere/python.exe"), None))
                watch = ConnectionWatch()
                watch.track("codex", process)
                watch.poll(self.journal, {"codex": listeners[0][1]}, core_pids={"codex": os.getpid()})
                self.assertEqual(watch.connected, {"codex"})
                event = next(c for c in self.journal.event.call_args_list
                             if c.args == ("codex", "进程连接专用端口"))
                self.assertIn(f"PID={process.pid}", event.kwargs["detail"])
            finally:
                process.stdin.close()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)

    @unittest.skipUnless(os.name == "nt", "Windows IP Helper and Toolhelp APIs")
    def test_native_two_custom_apps_keep_their_child_connections_separate(self):
        # Only ephemeral loopback listeners in this process stand in for the two cores.
        child = ("import socket,sys; "
                 "s=socket.create_connection(('127.0.0.1',int(sys.argv[1])),timeout=5); "
                 "sys.stdin.buffer.read(1); s.close()")
        launcher = ("import subprocess,sys; "
                    "p=subprocess.Popen([sys.executable,'-c',sys.argv[1],sys.argv[2]],stdin=subprocess.PIPE); "
                    "sys.stdin.buffer.read(1); p.stdin.close(); p.wait(timeout=5)")
        ports, children = {}, {}
        watch = ConnectionWatch()
        with ExitStack() as stack:
            for app in ("app-a", "app-b"):
                listener = stack.enter_context(socket.socket())
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                listener.settimeout(8)
                ports[app] = listener.getsockname()[1]
                parent = stack.enter_context(subprocess.Popen(
                    [sys.executable, "-c", launcher, child, str(ports[app])], stdin=subprocess.PIPE))
                stack.callback(parent.stdin.close)
                watch.track(app, parent)
                stack.enter_context(listener.accept()[0])
            watch.poll(self.journal, ports, active_paths={app: None for app in ports},
                       core_pids={app: os.getpid() for app in ports})
            self.assertEqual(watch.connected, set(ports))
            self.assertFalse(watch.other_proxies)
            for pid, (app, _) in watch._known.items():
                if pid != watch._roots[app].pid:
                    children[app] = pid
            self.assertEqual(set(children), set(ports))
            events = [c for c in self.journal.event.call_args_list if c.args[1] == "进程连接专用端口"]
            self.assertEqual(len(events), 2)
            for event in events:
                app = event.args[0]
                self.assertEqual(event.kwargs["port"], ports[app])
                self.assertIn(f"PID={children[app]} ", event.kwargs["detail"])


if __name__ == "__main__":
    unittest.main()
