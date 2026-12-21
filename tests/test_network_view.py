"""Exercise the real Tk dialog without starting the tray app or touching preferences."""
import tkinter as tk
import unittest

from antigravity_connection_watch import ConnectionInfo, RouteAlert
from antigravity_diagnostic_view import DiagnosticView
from antigravity_diagnostics import Reading
from antigravity_node_picker import configure_theme
from antigravity_routes import CLIENT_PORTS


class NetworkViewTests(unittest.TestCase):
    def setUp(self):
        root = tk.Tk()
        self.addCleanup(root.destroy)
        root.geometry("1000x700+12000+12000")
        configure_theme(root)
        root.update()
        self.states = {k: dict(enabled=k != "claude", port=p, choice=("a", "b")) for k, p in CLIENT_PORTS.items()}
        self.shields = {k: dict(enabled=False, active=False, error="") for k in CLIENT_PORTS}
        self.events, self.previous = [], {}
        self.view = DiagnosticView(root, self.events.append, "codex", self.states, {}, self.previous)
        self.view.handle(("network_state", self.shields, self.states))
        root.update()

    def test_no_implicit_probe_when_opening_and_no_mixed_sessions(self):
        v = self.view
        self.assertEqual(self.events, [("network_view", True)])
        self.assertIn("17899", v.route.cget("text"))
        v.dns_box.invoke()
        v.run_button.invoke()
        token = v.tickets["codex"]
        self.assertEqual(self.events[-1], ("network_start", ("codex", token, True, False)))
        v.tabs["claude"].invoke()
        self.assertTrue(v.run_button.instate(["disabled"]))
        self.assertIn("未开启", v.route.cget("text"))
        v.tabs["antigravity"].invoke()
        self.assertFalse(v.dns["antigravity"].get())
        self.assertIn("参考", v.names["score"].cget("text"))
        v.run_button.invoke()
        v.handle(("network_row", "codex", token, "site", Reading("codex-only")))
        self.assertNotIn("codex", v.values["site"].cget("text"))
        v.handle(("network_done", "codex", token, "1.1.1.1", ""))
        self.assertEqual(self.previous, {"codex": "1.1.1.1"})
        self.assertEqual(v.client, "antigravity")
        self.assertIn("antigravity", v.tickets)
        v.tabs["codex"].invoke()
        self.assertEqual(v.values["site"].cget("text"), "codex-only")
        v.run_button.invoke()
        v.handle(("network_done", "codex", v.tickets["codex"], "8.8.8.8", ""))
        self.assertIn("上次", v.notice.cget("text"))
        v.dismiss()
        self.assertEqual(self.events[-1], ("network_view", False))

    def test_stop_route_change_and_late_events_never_repaint_stale_results(self):
        v = self.view
        v.run_button.invoke()
        previous = v.tickets["codex"]
        v.run_button.invoke()
        self.assertEqual(self.events[-1], ("network_stop", "codex"))
        v.run_button.invoke()
        current = v.tickets["codex"]
        v.handle(("network_row", "codex", previous, "api", Reading("stale")))
        self.assertNotIn("stale", v.values["api"].cget("text"))
        v.handle(("network_row", "codex", current, "api", Reading("accepted")))
        self.assertEqual(v.values["api"].cget("text"), "accepted")
        changed = dict(self.states, codex=dict(self.states["codex"], choice=("a", "other")))
        v.handle(("network_state", self.shields, changed))
        v.handle(("network_done", "codex", current, "1.1.1.1", ""))
        self.assertFalse(self.previous)
        self.assertNotIn("codex", v.tickets)
        self.assertNotIn("accepted", v.values["api"].cget("text"))
        self.assertIn("other", v.route.cget("text"))
        v.observe({"codex": ConnectionInfo(alert=RouteAlert("公网 TCP"))})
        self.assertIn("公网 TCP", v.values["tcp"].cget("text"))

    def test_guard_requires_explicit_save_and_tracks_authorization_result(self):
        v = self.view
        self.assertTrue(v.save_button.instate(["disabled"]))
        v.shield_box.invoke()
        self.assertEqual(len(self.events), 1)
        v.tabs["claude"].invoke()
        self.assertFalse(v.intent["claude"].get())
        v.tabs["codex"].invoke()
        self.assertTrue(v.intent["codex"].get())
        v.save_button.invoke()
        self.assertEqual(self.events[-1], ("network_save", ("codex", True)))
        self.assertTrue(v.close_button.instate(["disabled"]))
        v.handle(("network_saved", "codex", self.shields, "已取消授权"))
        self.assertFalse(v.intent["codex"].get())
        self.assertIn("取消授权", v.notice.cget("text"))
        v.shield_box.invoke()
        v.save_button.invoke()
        states = dict(self.shields, codex=dict(enabled=True, active=True, error=""))
        v.handle(("network_saved", "codex", states, ""))
        self.assertIn("已生效", v.shield_state.cget("text"))
        v.shield_box.invoke()
        v.save_button.invoke()
        self.assertEqual(self.events[-1], ("network_save", ("codex", False)))
