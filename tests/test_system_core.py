"""Exercise the system listener with synthetic providers and loopback markers only."""

from contextlib import closing, ExitStack
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

if os.name == "nt":
    from antigravity_node_core import DedicatedCore
    from antigravity_system_core import SystemCore, _plan
    if __package__:
        from .test_core_coexistence import local_node
    else:
        from test_core_coexistence import local_node


def rule(domain, target, kind="suffix", **options):
    return dict(domain=domain, kind=kind, target=target, **options)


@unittest.skipUnless(os.name == "nt", "Windows proxy")
class RoutingPolicyTests(unittest.TestCase):
    def test_system_apps_follow_explicit_rules_and_precede_default(self):
        apps = {"codex": [r"C:\Tools\Code.exe"]}
        rules = [rule("direct.test", "direct"), rule("deny.test", "reject", **{"global": True})]
        for mode in ("rule", "global", "direct"):
            lines, groups = _plan({"mode": mode, "domestic": True, "bypass": ["corp.test"]},
                                  rules, {"codex": ("a", "b")}, {"a": "k"}, {"a": ["b"]}, system_apps=apps)
            pos = lines.index(r"PROCESS-PATH,C:\Tools\Code.exe,跟随 Codex")
            self.assertEqual(groups["跟随 Codex"], "k | b")
            self.assertLess(lines.index("DOMAIN-SUFFIX,corp.test,DIRECT"), pos)
            self.assertNotIn("DST-PORT,53,DIRECT", lines)
            if mode != "direct":
                self.assertLess(lines.index("DOMAIN-SUFFIX,deny.test,REJECT"), pos)
            if mode == "rule":
                self.assertLess(lines.index("DOMAIN-SUFFIX,direct.test,DIRECT"), pos)
                self.assertLess(pos, lines.index("GEOSITE,CN,DIRECT"))
            self.assertEqual(lines[-1], "MATCH,DIRECT" if mode == "direct" else "MATCH,REJECT")
        missing, _ = _plan({"mode": "rule"}, [], {}, {}, {}, system_apps=apps)
        self.assertIn(r"PROCESS-PATH,C:\Tools\Code.exe,REJECT", missing)

    def test_private_ranges_and_custom_bypass_precede_domain_rules(self):
        lines, _ = _plan({"mode": "rule", "domestic": True, "bypass": [
            "corp.test", "192.0.2.10", "2001:db8::42",
        ]}, [rule("corp.test", "reject")], {}, {}, {})
        for entry in ("DOMAIN-SUFFIX,corp.test,DIRECT", "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
                      "IP-CIDR,192.0.2.10/32,DIRECT,no-resolve", "IP-CIDR6,2001:db8::42/128,DIRECT,no-resolve"):
            self.assertLess(lines.index(entry), lines.index("DOMAIN-SUFFIX,corp.test,REJECT"))
        self.assertEqual(lines[-3:], ["GEOSITE,CN,DIRECT", "GEOIP,CN,DIRECT,no-resolve", "MATCH,REJECT"])

    def test_direct_and_global_skip_domestic(self):
        rules = [rule("app.test", "reject"), rule("web.test", "direct", **{"global": True})]
        lines, _ = _plan({"mode": "global", "domestic": True}, rules, {}, {}, {})
        self.assertEqual(lines[-2:], ["DOMAIN-SUFFIX,web.test,DIRECT", "MATCH,REJECT"])
        self.assertFalse(any("app.test" in line or "GEO" in line for line in lines))
        self.assertEqual(_plan({"mode": "direct", "domestic": True}, rules, {}, {}, {}),
                         (["MATCH,DIRECT"], {}))


@unittest.skipUnless(os.name == "nt", "Windows Mihomo")
class SystemCoreTests(unittest.TestCase):
    def setUp(self):
        if not SystemCore(profiles={}, port=0).core_source.is_file():
            self.skipTest("requires local Mihomo")
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.nodes = {name: stack.enter_context(local_node(name)) for name in ("default", "app", "other")}
        # The app and system intentionally have identically named nodes.
        self.profiles = {}
        for name, selected in (("one", "default"), ("two", "app")):
            profile = self.root / (name + ".json")
            nodes = [dict(self.nodes[selected], name="same-name")]
            if name == "two":
                nodes.append(self.nodes["other"])
            profile.write_text(json.dumps({"proxies": nodes}), encoding="utf-8")
            self.profiles[name] = profile
        self.core = stack.enter_context(SystemCore(profiles=self.profiles, port=0))
        self.choices = {"system": ("one", "same-name"), "codex": ("two", "same-name")}
        self.rules = [rule("app.test", "codex")]

    def configure(self, mode="rule", **settings):
        self.core.configure(self.profiles, dict(settings, mode=mode), self.rules, self.choices)

    def request(self, host, core=None):
        with closing(http.client.HTTPConnection("127.0.0.1", (core or self.core).port, timeout=3)) as conn:
            conn.request("GET", "http://" + host + "/probe")
            response = conn.getresponse()
            return response.status, response.read().decode()

    def test_late_created_runtime_uses_registered_node_only_in_expected_location(self):
        # The proxy is up before either synthetic helper exists. Only loopback is used.
        compiler = Path(os.environ["SystemRoot"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
        if not compiler.is_file():
            self.skipTest("requires .NET Framework compiler")
        root = self.root.resolve()
        runtime = root / "OpenAI/Codex/runtimes/cua_node"
        source = root / "Probe.cs"
        source.write_text("""
using System;
using System.IO;
using System.Net.Sockets;
class TestClient {
    static void Main(string[] args) {
        using (var sock = new TcpClient("127.0.0.1", int.Parse(args[0]))) {
            var s = sock.GetStream();
            var w = new StreamWriter(s, System.Text.Encoding.ASCII);
            w.WriteLine("GET http://private-runtime.test/probe HTTP/1.1");
            w.WriteLine("Host: private-runtime.test");
            w.WriteLine("Connection: close");
            w.WriteLine();
            w.Flush();
            Console.Write(new StreamReader(s).ReadToEnd());
        }
    }
}
""", encoding="ascii")
        main = root / "app/ChatGPT.exe"
        static = main.parent / "resources/cua_node/bin/node_repl.exe"
        with patch.dict(os.environ, LOCALAPPDATA=str(root)):
            self.core.configure(self.profiles, {"mode": "rule"}, [], self.choices,
                                system_apps={"codex": [str(main), str(static)]})
        for folder, expected in [(runtime / "0123456789abcdef", "app"),
                                 (runtime / "9876543210FEDCBA", "app"),
                                 (runtime / "other", "default"), (root / "Rider", "default")]:
            exe = folder / "bin/node_repl.exe"
            exe.parent.mkdir(parents=True)
            subprocess.run([compiler, "/nologo", "/out:" + str(exe), source], check=True,
                           creationflags=subprocess.CREATE_NO_WINDOW, timeout=15)
            reply = subprocess.check_output([exe, str(self.core.port)], timeout=6,
                                            creationflags=subprocess.CREATE_NO_WINDOW)
            self.assertEqual(reply.split(b"\r\n\r\n")[-1], expected.encode())

    def test_process_fallback_on_system_listener_uses_app_node_and_logs_live_chain(self):
        # Both upstreams are loopback HTTP markers. No TUN or Windows proxy changes.
        apps = {"codex": [sys.executable]}
        rules = [rule("blocked.test", "reject"), rule("manual.test", "system")]
        self.core.configure(self.profiles, {"mode": "rule"}, rules, self.choices, system_apps=apps)
        self.assertEqual(self.request("process.test"), (200, "app"))
        self.assertEqual(self.request("blocked.test")[0], 502)
        self.assertEqual(self.request("manual.test"), (200, "default"))
        self.assertEqual(self.request(f"127.0.0.1:{self.nodes['other']['port']}"), (200, "other"))
        curl = Path(os.environ["SystemRoot"]) / "System32/curl.exe"
        if curl.is_file():
            # A different process on the same listener and URL must keep the default.
            data = subprocess.check_output(
                [str(curl), "--disable", "--silent", "--fail", "--max-time", "3", "--noproxy", "",
                 "--proxy", f"http://127.0.0.1:{self.core.port}", "http://process.test/probe"],
                creationflags=subprocess.CREATE_NO_WINDOW, timeout=5)
            self.assertEqual(data, b"default")
        with closing(http.client.HTTPConnection("127.0.0.1", self.core.port, timeout=3)) as conn:
            conn.set_tunnel("process.test", 443)
            conn.connect()
            deadline = time.monotonic() + 1
            while not self.core.connection_snapshot() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertIn(("process.test", "443", ["进程规则", "跟随 Codex", "two / same-name"]),
                          self.core.connection_snapshot().values())
            self.assertIn("codex", self.core.traffic_sample["owners"].values())
            conn.request("GET", "/probe")
            self.assertEqual(conn.getresponse().read(), b"app")
        self.choices["codex"] = ("two", "other")
        self.core.configure(self.profiles, {"mode": "global"}, [], self.choices, system_apps=apps)
        self.assertEqual(self.request("process.test"), (200, "other"))
        self.core.configure(self.profiles, {"mode": "global"}, [], self.choices, system_apps={})
        self.assertEqual(self.request("process.test"), (200, "default"))

    def test_ordered_rules_global_exceptions_and_lan_bypass(self):
        self.rules = [
            rule("login.app.test", "system", "exact"),
            rule("ignored.app.test", "reject", enabled=False),
            rule("app.test", "codex"),
            rule("shared.test", "codex", **{"global": True}),
        ]
        self.configure()
        self.assertEqual(self.request("app.test"), (200, "app"))
        self.assertEqual(self.request("ignored.app.test"), (200, "app"))
        self.assertEqual(self.request("login.app.test"), (200, "default"))
        self.assertEqual(self.request("sub.login.app.test"), (200, "app"))
        self.assertEqual(self.request("notapp.test"), (200, "default"))
        self.configure("global")
        self.assertEqual(self.request("app.test"), (200, "default"))
        self.assertEqual(self.request("shared.test"), (200, "app"))
        local = f"127.0.0.1:{self.nodes['other']['port']}"
        self.assertEqual(self.request(local), (200, "other"))
        self.core.configure({}, {"mode": "direct"}, self.rules, {})
        self.assertEqual(self.request(local), (200, "other"))
        self.assertEqual(self.core.catalog(), {})

    def test_missing_targets_fail_closed_unless_explicit_fallback(self):
        self.rules.append(rule("fallback.test", "codex", fail_closed=False))
        self.choices["codex"] = ("two", "no-such-node")
        self.configure()
        self.assertEqual(self.request("app.test")[0], 502)
        self.assertEqual(self.request("fallback.test"), (200, "default"))
        self.choices["system"] = None
        self.configure()
        for host in ("app.test", "fallback.test", "other.test"):
            self.assertEqual(self.request(host)[0], 502)

    def test_changes_and_shutdown_are_isolated_from_application_listener(self):
        with DedicatedCore(profiles=self.profiles, port=0, client="codex") as app:
            app.choose("two", "same-name")
            self.assertNotEqual(app.port, self.core.port)
            self.assertNotEqual(app.process.pid, self.core.process.pid)
            for mode in ("rule", "direct", "global"):
                self.configure(mode)
                self.assertEqual(self.request("unrelated.test", app), (200, "app"))
            self.assertEqual(self.request("unrelated.test"), (200, "default"))
        self.configure()
        self.assertEqual(self.request("app.test"), (200, "app"))

    def test_node_switch_preserves_existing_tunnel_and_actual_chain(self):
        self.configure()
        with closing(http.client.HTTPConnection("127.0.0.1", self.core.port, timeout=3)) as conn:
            conn.set_tunnel("host.app.test", 443)
            conn.connect()
            deadline = time.monotonic() + 1
            while not self.core.connection_snapshot() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.choices["codex"] = ("two", "other")
            self.configure()
            self.assertEqual(self.request("app.test"), (200, "other"))
            self.assertIn(("host.app.test", "443", ["域名后缀 app.test", "跟随 Codex", "two / same-name"]),
                          self.core.connection_snapshot().values())
            conn.request("GET", "/probe")
            self.assertEqual(conn.getresponse().read(), b"app")

    def test_validation_and_failed_reload_leave_previous_configuration(self):
        self.configure()
        self.rules.append(rule("bad.test,DIRECT", "codex"))
        with self.assertRaises(ValueError):
            self.configure()
        self.assertEqual(self.request("app.test"), (200, "app"))
        self.rules.pop()
        request = self.core._request
        failed = False

        def fail_once(method, path, *args, **kwargs):
            nonlocal failed
            if not failed and method == "PUT" and path.startswith("/proxies/"):
                failed = True
                raise RuntimeError("selection failed")
            return request(method, path, *args, **kwargs)

        with patch.object(self.core, "_request", side_effect=fail_once):
            with self.assertRaisesRegex(RuntimeError, "selection failed"):
                self.configure("global")
        self.assertEqual(self.request("app.test"), (200, "app"))
        self.assertEqual(self.request("other.test"), (200, "default"))

    def test_profile_replacement_revalidates_nodes(self):
        self.configure()
        self.profiles["two"].write_text(json.dumps({"proxies": [self.nodes["other"]]}), encoding="utf-8")
        self.configure()
        self.assertEqual(self.request("app.test")[0], 502)
        self.assertEqual(self.request("other.test"), (200, "default"))
        self.choices["codex"] = ("two", "other")
        self.configure()
        self.assertEqual(self.request("app.test"), (200, "other"))

    def test_domestic_uses_only_local_databases(self):
        with patch.object(sys, "frozen", True, create=True), \
                patch.object(self.core, "core_source", self.root / "core.exe"):
            with self.assertRaisesRegex(RuntimeError, "geosite.dat"):
                self.configure(domestic=True)
        for name in ("Country.mmdb", "geosite.dat"):
            if not (self.core.core_source.parent / name).is_file() and not (
                    Path(os.environ["APPDATA"]) / "io.github.clash-verge-rev.clash-verge-rev" / name).is_file():
                self.skipTest("local databases not installed")
        self.configure(domestic=True)
        rules = self.core._request("GET", "/rules")["rules"]
        self.assertEqual([r["type"] for r in rules[-3:]], ["GeoSite", "GeoIP", "Match"])
        self.assertGreater(rules[-3]["size"], 0)
        self.assertEqual(self.request("app.test"), (200, "app"))

    def test_direct_can_start_without_subscriptions(self):
        with SystemCore(profiles={}, port=0) as direct:
            direct.configure({}, {"mode": "direct", "domestic": True}, [], {})
            self.assertEqual(self.request(f"127.0.0.1:{self.nodes['other']['port']}", direct),
                             (200, "other"))
            self.assertEqual(direct.catalog(), {})
