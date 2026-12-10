"""Exercise both startup orders with real Mihomo processes and loopback-only traffic."""

from contextlib import ExitStack, contextmanager
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
from socketserver import StreamRequestHandler, ThreadingTCPServer
import subprocess
import tempfile
from threading import Thread
import time
import unittest

if os.name == "nt":
    from antigravity_connection_watch import _WindowsTables
    from antigravity_node_core import DedicatedCore


INSTALLED_CORE = Path(os.environ.get("ProgramFiles", "")) / "Clash Verge/verge-mihomo.exe"


class Marker(StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(3)
        line = self.rfile.readline()
        while self.rfile.readline().strip():
            pass
        if line.startswith(b"CONNECT "):
            self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            while self.rfile.readline().strip():
                pass
        data = self.server.marker
        self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(data)).encode() +
                         b"\r\nConnection: close\r\n\r\n" + data)


@contextmanager
def local_node(label):
    with ThreadingTCPServer(("127.0.0.1", 0), Marker) as server:
        server.marker = label.encode()
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            yield {"name": label, "type": "http", "server": "127.0.0.1", "port": server.server_address[1]}
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def verge_peer(root, node):
    # A distinct fixture image keeps normal Clash startups on this machine
    # independent of the test. No installed service or user's config is touched.
    exe = root / "clash-test-peer.exe"
    shutil.copyfile(INSTALLED_CORE, exe)
    with socket.socket() as slot:
        slot.bind(("127.0.0.1", 0))
        port = slot.getsockname()[1]
    settings = {"port": port, "allow-lan": False, "log-level": "silent",
                "proxies": [node], "rules": ["MATCH," + node["name"]]}
    with subprocess.Popen([str(exe), "-d", str(root), "-f", "-"], stdin=subprocess.PIPE,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          creationflags=subprocess.CREATE_NO_WINDOW) as proc:
        try:
            with proc.stdin as stream:
                stream.write(json.dumps(settings).encode())
            deadline = time.monotonic() + 8
            while proc.poll() is None and time.monotonic() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                raise RuntimeError("Clash peer failed to open its test listener")
            yield proc, port
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=5)


def request(port):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.request("GET", "http://127.0.0.1:1/probe")
        response = connection.getresponse()
        return response.status, response.read().decode()
    finally:
        connection.close()


@unittest.skipUnless(os.name == "nt" and INSTALLED_CORE.is_file(), "requires installed Windows Mihomo")
class CoexistenceTests(unittest.TestCase):
    def test_both_orders_and_independent_shutdown(self):
        for anti_first in (True, False):
            with self.subTest(anti_first=anti_first), tempfile.TemporaryDirectory() as folder, \
                    local_node("anti") as anti_node, local_node("clash") as clash_node:
                root = Path(folder)
                profile = root / "test-profile.json"
                profile.write_text(json.dumps({"proxies": [anti_node]}), encoding="utf-8")
                with ExitStack() as anti, ExitStack() as clash:
                    core = DedicatedCore(profiles={"test": profile}, port=0, client="codex")
                    if anti_first:
                        anti.enter_context(core)
                    peer, peer_port = clash.enter_context(verge_peer(root, clash_node))
                    if not anti_first:
                        anti.enter_context(core)
                    core.choose("test", "anti")
                    # Verge 2.5.10 compares the Toolhelp process entry's szExeFile.
                    processes = _WindowsTables().processes()
                    self.assertEqual(processes[core.process.pid][1].lower(), "antiwall.core.exe")
                    self.assertEqual(processes[peer.pid][1].lower(), "clash-test-peer.exe")
                    self.assertTrue(core._owns_listener())
                    self.assertNotEqual(core.port, peer_port)
                    self.assertEqual(request(core.port), (200, "anti"))
                    self.assertEqual(request(peer_port), (200, "clash"))
                    if anti_first:
                        anti.close()
                        self.assertEqual(request(peer_port), (200, "clash"))
                    else:
                        clash.close()
                        self.assertEqual(request(core.port), (200, "anti"))
                self.assertIsNotNone(core.process.poll())
                self.assertIsNotNone(peer.poll())
                self.assertFalse(core.workdir.exists())
                for port in (core.port, peer_port):
                    with socket.socket() as probe:
                        probe.settimeout(0.25)
                        self.assertNotEqual(probe.connect_ex(("127.0.0.1", port)), 0)
