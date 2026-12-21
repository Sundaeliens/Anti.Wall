"""No live service or account required. All network fixtures stay on loopback."""
from concurrent.futures import Future
from contextlib import closing, ExitStack
import json
import os
from pathlib import Path
from queue import Queue
import socket
from socketserver import StreamRequestHandler, ThreadingTCPServer
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import antigravity_diagnostics as net
from antigravity_connection_watch import ConnectionWatch, _WindowsTables
from antigravity_routes import CLIENT_PORTS


CHOICE = ("group", "node")


def make_core(app):
    core = Mock(client=app, port=CLIENT_PORTS[app])
    core.selected.return_value = CHOICE
    core.process.poll.return_value = None
    core._owns_listener.return_value = True
    return core


def replies(port, host, path, timeout, context, *, verify_peer, head=False):
    if head:
        return (404 if "googleapis" in host else 200), b""
    if host == net.V6:
        return 200, b"ip=2606:4700:4700::1111\nloc=US\n"
    return 200, b"fl=test\nip=1.1.1.1\nloc=AU\n"


class DiagnosticsTests(unittest.TestCase):
    def test_only_correct_app_port_and_destinations_no_external_lookup_by_default(self):
        for app, endpoints in net.SERVICES.items():
            rows = {}
            test = net.Diagnostic(app, make_core(app), CHOICE, {})
            with patch.object(net, "tunnel_request", side_effect=replies) as get:
                ip = test.run(rows.__setitem__)
            self.assertEqual(ip, "1.1.1.1")
            self.assertEqual({c.args[0] for c in get.call_args_list}, {CLIENT_PORTS[app]})
            self.assertEqual({c.args[1] for c in get.call_args_list}, {*endpoints, net.REFERENCE, net.V6})
            self.assertEqual(len(get.call_args_list), 4)
            self.assertEqual(set(rows), {"site", "api", "reference", "ipv6", "udp"})
            self.assertEqual(rows["site"].ip, "" if app == "antigravity" else ip)
            self.assertIn("::", rows["ipv6"].ip)
            if app == "antigravity":
                self.assertIn("仅测根路径", rows["api"].text)
                self.assertEqual(rows["api"].level, "info")
            self.assertNotIn("泄漏", rows["udp"].text)

    def test_unverified_closed_changed_and_wrong_routes_do_not_send_probes(self):
        core = make_core("claude")
        with self.assertRaises(ValueError):
            net.Diagnostic("custom", core, CHOICE, {})
        with self.assertRaises(ValueError):
            net.Diagnostic("claude", None, CHOICE, {})
        with self.assertRaises(ValueError):
            net.Diagnostic("codex", core, CHOICE, {})
        for failure in ("closed", "owner", "changed", "control", "cancel"):
            core = make_core("claude")
            test = net.Diagnostic("claude", core, CHOICE, {}, dns=True, reputation=True)
            if failure == "closed":
                core.process.poll.return_value = 9
            elif failure == "owner":
                core._owns_listener.return_value = False
            elif failure == "changed":
                core.selected.return_value = ("group", "other")
            elif failure == "control":
                core.selected.side_effect = OSError("sensitive data")
            else:
                test.cancel.set()
            with patch.object(net, "tunnel_request") as get, self.assertRaises(net.RouteChanged):
                test.run(Mock())
            get.assert_not_called()

    def test_outgoing_connect_has_only_a_numeric_loopback_socket_and_never_retries_direct(self):
        with closing(socket.socket()) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(3)
            destination = listener.getsockname()
            probes = []

            def receive():
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(3)
                    probes.append(conn.recv(1024))
                    conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")

            for host in ("unresolvable.invalid", net.V6):
                thread = threading.Thread(target=receive)
                thread.start()
                try:
                    with patch("socket.getaddrinfo", wraps=socket.getaddrinfo) as lookup, self.assertRaises(OSError):
                        net.tunnel_request(destination[1], host, "/", 2, net.ssl.create_default_context(), verify_peer=Mock())
                    self.assertEqual([c.args[:2] for c in lookup.call_args_list], [destination])
                finally:
                    thread.join(4)
                self.assertFalse(thread.is_alive())
                name = host if host != net.V6 else "[" + host + "]"
                self.assertTrue(probes[-1].startswith(f"CONNECT {name}:443 HTTP/".encode()))
                self.assertNotIn(b"Authorization", probes[-1])
                self.assertNotIn(b"Cookie", probes[-1])

    def test_replaced_port_gets_no_connect_hostname_or_payload(self):
        with closing(socket.socket()) as server:
            server.bind(("127.0.0.1", 0))
            server.settimeout(3)
            server.listen()
            test = net.Diagnostic("claude", make_core("claude"), CHOICE, {})
            with patch.object(net, "_verify_peer", side_effect=OSError()), self.assertRaises(net.RouteChanged):
                net.tunnel_request(server.getsockname()[1], "private.invalid", "/", 2, net.ssl.create_default_context(),
                                   verify_peer=test.check_peer)
            self.assertTrue(test.cancel.is_set())
            with closing(server.accept()[0]) as peer:
                peer.settimeout(2)
                self.assertEqual(peer.recv(64), b"")

    def test_route_changes_mid_check_never_publish_a_final_ip_or_score(self):
        core = make_core("codex")
        core._owns_listener.side_effect = [True, False]
        test = net.Diagnostic("codex", core, CHOICE, {}, reputation=True)
        with patch.object(net, "tunnel_request", side_effect=replies), patch.object(test, "score") as score:
            with self.assertRaises(net.RouteChanged):
                test.run(Mock())
        score.assert_not_called()

    def test_failed_site_never_becomes_reference_ip_and_errors_do_not_expose_secrets(self):
        def fail_site(port, host, *args, **kwargs):
            if host == "claude.ai":
                raise TimeoutError("https://private.example/?token=SECRET")
            return replies(port, host, *args, **kwargs)

        rows = {}
        test = net.Diagnostic("claude", make_core("claude"), CHOICE, {}, reputation=True)
        with patch.object(net, "tunnel_request", side_effect=fail_site) as get:
            self.assertEqual(test.run(rows.__setitem__), "")
        self.assertEqual(rows["reference"].ip, "1.1.1.1")
        self.assertEqual(rows["site"].level, "bad")
        self.assertNotIn("SECRET", str(rows))
        self.assertIn("跳过", rows["score"].text)
        self.assertNotIn(net.COFFEE, [c.args[1] for c in get.call_args_list])

    def test_dns_uses_one_random_token_and_ignores_pixel_http_failures(self):
        test = net.Diagnostic("claude", make_core("claude"), CHOICE, {}, dns=True)
        test.cancel.wait = Mock(return_value=False)
        with patch.object(net.secrets, "token_hex", return_value="probe"), patch.object(
                test, "get", side_effect=[TimeoutError(), OSError(),
                    (200, b'{"dns_servers":["8.8.8.8","8.8.8.8","1.1.1.1"]}')]) as get:
            result = test.dns_sample()
        self.assertIn("2 个", result.text)
        self.assertEqual([c.args[:2] for c in get.call_args_list], [
            ("probe-1.d.ip.net.coffee", "/pixel.gif"), ("probe-2.d.ip.net.coffee", "/pixel.gif"),
            (net.COFFEE, "/api/dns/result/probe")])
        with patch.object(test, "get", side_effect=TimeoutError()):
            self.assertIn("无法判断", test.dns_sample().text)

    def test_no_score_for_local_or_tainted_ip_and_no_redirects(self):
        test = net.Diagnostic("codex", make_core("codex"), CHOICE, {}, reputation=True)
        with patch.object(test, "get") as fetch:
            for ip in ("127.0.0.1", "::1", "fe80::1%1", "10.0.1.1", "224.0.0.1", "1.2.3.4?q=1", "", None):
                with self.assertRaises(ValueError):
                    test.score(ip)
            fetch.assert_not_called()
            fetch.return_value = 302, b"{}"
            with self.assertRaises(ValueError):
                test.score("1.1.1.1")
            self.assertEqual(fetch.call_count, 1)
            fetch.return_value = 200, b'{"trust_score":80,"is_vpn":true,"isResidential":false}'
            result = test.score("1.1.1.1")
            self.assertIn("80 / 100", result.text)
            self.assertIn("VPN", result.text)
            fetch.return_value = 200, b'{"trust_score":false}'
            self.assertEqual(test.score("1.1.1.1").level, "warn")

    def test_controller_isolates_jobs_and_ignores_superseded_tickets(self):
        commands, events = Queue(), Queue()
        jobs = net.DiagnosticJobs(commands, events)
        self.addCleanup(jobs.close)
        routes = SimpleNamespace(cores={k: make_core(k) for k in net.SERVICES}, choice=lambda _: CHOICE)
        calls = [Future() for _ in range(4)]
        with patch.object(jobs.pool, "submit", side_effect=calls):
            for app in net.SERVICES:
                jobs.start(routes, ConnectionWatch(), app, app, False, False)
            jobs.start(routes, ConnectionWatch(), "claude", "new", True, False)
        self.assertTrue(calls[0].cancelled())
        jobs.finish("claude", "claude")
        self.assertTrue(events.empty())
        routes.cores.pop("codex")
        jobs.check_routes(routes)
        self.assertTrue(calls[1].cancelled())
        self.assertEqual(events.get_nowait()[:4], ("network_done", "codex", "codex", ""))
        self.assertEqual(set(jobs.active), {"claude", "antigravity"})
        calls[3].set_result("1.1.1.1")
        jobs.finish("claude", "new")
        self.assertEqual(events.get_nowait(), ("network_done", "claude", "new", "1.1.1.1", ""))
        jobs.stop("antigravity")
        self.assertTrue(calls[2].cancelled())

    @unittest.skipUnless(os.name == "nt", "Windows private cores")
    def test_three_real_cores_forward_the_correct_connect_names_to_private_mock_nodes(self):
        from antigravity_node_core import DedicatedCore
        folder = Path(__file__).resolve().parents[1] / "Antigravity便携版/core"
        if not (folder / "mihomo.exe").is_file():
            self.skipTest("needs portable core")

        class Reject(StreamRequestHandler):
            def handle(self):
                self.connection.settimeout(3)
                first = self.rfile.readline(1024)
                if first.startswith(b"CONNECT "):
                    self.server.received.add(first.split()[1].decode())
                while self.rfile.readline(1024).strip():
                    pass
                self.wfile.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")

        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            stack.enter_context(patch("antigravity_node_core.core_dir", return_value=folder))
            stack.enter_context(patch.dict(CLIENT_PORTS))
            targets, nodes = {}, {}
            for app in net.SERVICES:
                server = stack.enter_context(ThreadingTCPServer(("127.0.0.1", 0), Reject))
                targets[app] = server.received = set()
                worker = threading.Thread(target=server.serve_forever, args=(0.04,), daemon=True)
                worker.start()
                stack.callback(worker.join, 2)
                stack.callback(server.shutdown)
                node = dict(type="http", name="node", server="127.0.0.1", port=server.server_address[1])
                profile = Path(temp) / f"{app}.json"
                profile.write_text(json.dumps({"proxies": [node]}), encoding="utf-8")
                core = stack.enter_context(DedicatedCore(profiles={"group": profile}, port=0, client=app))
                core.choose(*CHOICE)
                CLIENT_PORTS[app] = core.port
                nodes[app] = core
            self.assertEqual(len(set(CLIENT_PORTS.values())), 3)
            for app, core in nodes.items():
                test = net.Diagnostic(app, core, CHOICE, {})
                self.assertEqual(test.run(lambda *_: None), "")
            for app, endpoints in net.SERVICES.items():
                self.assertEqual(targets[app], {host + ":443" for host in (*endpoints, net.REFERENCE)}
                                 | {"[" + net.V6 + "]:443"})

    @unittest.skipUnless(os.name == "nt", "Windows UDP table")
    def test_udp_uses_live_pid_and_creation_time_and_no_packets(self):
        tables = _WindowsTables()
        born = tables.born(-1)
        mine = {os.getpid(): born}
        with closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) as udp:
            before = tables.udp_counts(mine)
            udp.bind(("127.0.0.1", 0))
            after = tables.udp_counts(mine)
            self.assertEqual(after, (before[0] + 1, before[1]))
            self.assertIsNone(tables.udp_counts({os.getpid(): born - 1}))
            self.assertIsNone(tables.udp_counts({}))
            watch = ConnectionWatch()
            watch._known = {os.getpid(): ("codex", born), 200: ("claude", 20)}
            self.assertEqual(watch.identities("codex"), mine)
            watch._sampling_failed = True
            self.assertFalse(watch.identities("codex"))
