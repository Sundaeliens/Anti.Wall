"""Real Win32 window and process lifecycle, using only a uniquely named test app."""

from contextlib import ExitStack
from ipaddress import ip_address
import os
from pathlib import Path
from queue import Queue
import subprocess
import tempfile
import time
import unittest
from unittest.mock import Mock, call, patch
import uuid

import antigravity_clients as clients
import antigravity_reconnect as reconnect


_CLIENT = r"""
using System;
using System.Runtime.InteropServices;
using System.Windows.Forms;

class Client {
    delegate IntPtr Handler(IntPtr hwnd, uint msg, IntPtr w, IntPtr l);
    static Handler proc = Handle;
    static IntPtr window;
    static string ready;
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    struct WNDCLASS {
        public uint style;
        public Handler callback;
        public int extra, windowExtra;
        public IntPtr instance, icon, cursor, background;
        public string menu, name;
    }
    [DllImport("user32", CharSet=CharSet.Unicode)]
    static extern ushort RegisterClass(ref WNDCLASS wc);
    [DllImport("user32", CharSet=CharSet.Unicode)]
    static extern IntPtr CreateWindowEx(int ex, string type, string title, int style,
        int x, int y, int w, int h, IntPtr parent, IntPtr menu, IntPtr instance, IntPtr param);
    [DllImport("user32", CharSet=CharSet.Unicode)]
    static extern IntPtr DefWindowProc(IntPtr hwnd, uint msg, IntPtr w, IntPtr l);
    [DllImport("user32")]
    static extern bool DestroyWindow(IntPtr hwnd);
    static IntPtr Handle(IntPtr hwnd, uint msg, IntPtr w, IntPtr l) {
        if (msg == 0x10) Environment.Exit(ready == null ? 0 : 7); // Never close the splash.
        return DefWindowProc(hwnd, msg, w, l);
    }
    static IntPtr ShowWindow(WNDCLASS wc) {
        // No activation, no taskbar button, visible to EnumWindows but entirely offscreen.
        return CreateWindowEx(0x08000080, wc.name, "Antigravity", unchecked((int)0x90000000),
                -30000, -30000, 800, 500, IntPtr.Zero, IntPtr.Zero, wc.instance, IntPtr.Zero);
    }
    static int Main(string[] args) {
        if (args.Length != 1) return 1;
        if (args[0] == "--import") return Console.ReadLine() == "stop" ? 0 : 8;
        if (args[0] != "--updated" && args[0] != "--test-unmarked") {
            return args[0] == "--proxy-server=" + Environment.GetEnvironmentVariable("HTTPS_PROXY")
                && Console.ReadLine() == "stop" ? 0 : 2;
        }
        WNDCLASS wc = new WNDCLASS();
        wc.callback = proc;
        wc.name = "Chrome_WidgetWin_1";
        wc.instance = Marshal.GetHINSTANCE(typeof(Client).Module);
        if (RegisterClass(ref wc) == 0) return 3;
        ready = Environment.GetEnvironmentVariable("AW_TEST_READY_FILE");
        window = ShowWindow(wc);
        if (window == IntPtr.Zero) return 4;
        Timer swap = new Timer();
        swap.Interval = 40;
        swap.Tick += delegate {
            if (!System.IO.File.Exists(ready)) return;
            swap.Stop();
            if (!DestroyWindow(window)) Environment.Exit(9);
            ready = null;
            window = ShowWindow(wc);
            if (window == IntPtr.Zero) Environment.Exit(4);
        };
        if (ready != null) swap.Start();
        Timer timeout = new Timer();
        timeout.Interval = 8000;
        timeout.Tick += delegate { Environment.Exit(5); };
        timeout.Start();
        Application.Run();
        return 6;
    }
}
"""


@unittest.skipUnless(os.name == "nt", "Windows desktop integration")
class UpdateRoundtrip(unittest.TestCase):
    def test_only_the_throwaway_client_is_restarted(self):
        self.run_roundtrip(splash=False)

    def test_startup_window_replaced_with_same_image_import_helper(self):
        self.run_roundtrip(splash=True)

    def test_unmarked_restart_with_brief_external_tcp(self):
        self.run_roundtrip(splash=False, unmarked=True)

    def test_guarded_update_with_real_window_and_simulated_policy(self):
        self.run_roundtrip(splash=True, guarded=True)

    def run_roundtrip(self, splash, unmarked=False, guarded=False):
        compiler = Path(os.environ["SystemRoot"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
        if not compiler.is_file():
            self.skipTest("Requires .NET Framework csc.exe")
        with tempfile.TemporaryDirectory(prefix="antiwall-test-") as folder, ExitStack() as scope:
            path = Path(folder) / ("aw" + uuid.uuid4().hex + ".exe")
            path.with_suffix(".cs").write_text(_CLIENT, encoding="ascii")
            subprocess.run([str(compiler), "/nologo", "/r:System.Windows.Forms.dll", path.with_suffix(".cs").name],
                           cwd=folder, check=True, timeout=15, creationflags=subprocess.CREATE_NO_WINDOW)
            key, port = "antigravity", 17897
            scope.enter_context(patch.object(reconnect, "_GUI_NAMES", {key: {path.name}}))
            scope.enter_context(patch.object(clients, "_launched", {}))
            scope.enter_context(patch.object(clients, "_desktop_running", return_value=False))
            spawn = subprocess.Popen

            def stop(child):
                if child.poll() is None:
                    child.communicate(b"stop\n", timeout=10)
                child.stdin.close()
                self.assertIsNotNone(child.wait(timeout=1))

            def start(argv, **kwargs):
                self.assertEqual(Path(argv[0]), path)
                child = spawn(argv, stdin=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW, **kwargs)
                scope.callback(stop, child)
                return child

            scope.enter_context(patch.object(clients.subprocess, "Popen", side_effect=start))
            gate = None
            if guarded:
                # Keep the real desktop and proxy argument lifecycle but never
                # install a blocker or touch the user's current listeners.
                core = Mock(port=port)
                core.process.poll.return_value = None
                core._owns_listener.return_value = True
                core.selected.return_value = ("provider", "original")
                routes = Mock(cores={key: core}, ports={key: port})
                routes.choice.return_value = core.selected.return_value
                routes.reference.side_effect = lambda choice: choice
                policy = Mock(auto={key}, locks={key: Mock(paths=(path,))})
                policy.options.return_value = {"locked": True}
                policy.renew.return_value = True
                gate = reconnect.RecoveryGate(routes, policy, Queue())
            worker = reconnect.AutoReconnect(gate=gate)
            launched, checks, events = [], [], []
            route = {key: (path, port, os.getpid())}

            def launch(client):
                child = clients.launch_client(client, path, port)
                worker.track(client, child, path)
                launched.append(child)

            launch(key)
            stop(launched[0])
            self.assertEqual(launched[0].returncode, 0)
            env = os.environ.copy()
            env.pop("AW_TEST_READY_FILE", None)
            if splash:
                # A changed image also matches the helper's path and fingerprint.
                # Its --import flag, not an unchanged file, must exclude it.
                previous = path.stat().st_mtime_ns
                os.utime(path, ns=(previous, previous + 2_000_000_000))
                self.assertNotEqual(path.stat().st_mtime_ns, previous)
                helper = start([str(path), "--import"])
                ready = path.with_suffix(".ready")
                env["AW_TEST_READY_FILE"] = str(ready)
            updated = start([str(path), "--test-unmarked" if unmarked else "--updated"], env=env)
            if unmarked:
                # Use the real window, image, command line, process tree and WM_CLOSE.
                # Simulate just one TCP observation. No packet leaves this machine.
                seen = []

                def sample(pids, cores, peers, *, established_only):
                    self.assertTrue(established_only)
                    self.assertIn(updated.pid, pids)
                    seen.append(updated.pid)
                    return {(updated.pid, ip_address("8.8.8.8"), 443)} if len(seen) == 1 else set()

                scope.enter_context(patch.object(worker._api, "connections", side_effect=sample))
            born = worker._api.born(int(updated._handle))
            clock = scope.enter_context(patch.object(reconnect, "_now"))
            close = scope.enter_context(patch.object(worker._api, "request_close", wraps=worker._api.request_close))

            def poll(age):
                clock.return_value = born + age * reconnect._SECOND
                worker.poll(route, checks.append, launch, lambda c, msg: events.append(msg))

            def wait_for_window(previous=0):
                until = time.monotonic() + 2
                while time.monotonic() < until:
                    self.assertIsNone(updated.poll(), events)
                    hwnd = worker._api.main_window(updated.pid)
                    if hwnd and hwnd != previous:
                        return hwnd
                    time.sleep(.03)
                self.fail("Fixture window did not appear")

            window = wait_for_window()
            if unmarked:
                poll(3)
                self.assertTrue(any("无更新标记" in msg for msg in events), events)
                close.assert_not_called()
            if splash:
                poll(4)
                poll(7)
                close.assert_not_called()
                ready.touch()
                window = wait_for_window(window)
                poll(8)
                poll(9)
                close.assert_not_called()
                self.assertIsNone(updated.poll(), events)
            age = 10
            end = time.monotonic() + 3
            while len(launched) == 1 and time.monotonic() < end:
                poll(age)
                age = min(18, age + 1)
                time.sleep(0.05)
            self.assertEqual(len(launched), 2, (events, updated.poll()))
            self.assertEqual(updated.wait(timeout=1), 0)
            close.assert_called_once()
            target = close.call_args.args[0]
            self.assertEqual((target.pid, target.window), (updated.pid, window))
            if guarded:
                self.assertEqual(checks, [])
                self.assertEqual(policy.bind.call_args_list, [call(key, None), call(key, core.process)])
                self.assertEqual(policy.renew.call_args_list, [call(key, None, recheck=True)] * 2)
                self.assertFalse(gate.pins)
                policy.ensure.assert_not_called()
            else:
                self.assertEqual(checks, [key, key])
            self.assertTrue(any("已请求正常关闭" in msg for msg in events), events)
            self.assertIn("重新启动", events[-1])
            if splash:
                self.assertIsNone(helper.poll())
                stop(helper)
                self.assertEqual(helper.returncode, 0)
            self.assertIs(worker._tracked[key].process, launched[-1])
            args = worker._api.arguments(int(launched[-1]._handle))
            self.assertEqual(args, [f"--proxy-server=http://127.0.0.1:{port}"])
            stop(launched[-1])
            self.assertEqual(launched[-1].returncode, 0)
        self.assertFalse(Path(folder).exists())
