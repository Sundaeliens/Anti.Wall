"""Real Win32 window and process lifecycle, using only a uniquely named test app."""

from contextlib import ExitStack
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch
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
    static IntPtr Handle(IntPtr hwnd, uint msg, IntPtr w, IntPtr l) {
        if (msg == 0x10) Environment.Exit(0); // Only a WM_CLOSE is a successful update exit.
        return DefWindowProc(hwnd, msg, w, l);
    }
    static int Main(string[] args) {
        if (args.Length != 1) return 1;
        if (args[0] != "--updated") {
            return args[0] == "--proxy-server=" + Environment.GetEnvironmentVariable("HTTPS_PROXY")
                && Console.ReadLine() == "stop" ? 0 : 2;
        }
        WNDCLASS wc = new WNDCLASS();
        wc.callback = proc;
        wc.name = "Chrome_WidgetWin_1";
        wc.instance = Marshal.GetHINSTANCE(typeof(Client).Module);
        if (RegisterClass(ref wc) == 0) return 3;
        // No activation, no taskbar button, visible to EnumWindows but entirely offscreen.
        if (CreateWindowEx(0x08000080, wc.name, "", unchecked((int)0x90000000),
                -30000, -30000, 2, 2, IntPtr.Zero, IntPtr.Zero, wc.instance, IntPtr.Zero) == IntPtr.Zero)
            return 4;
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
            worker = reconnect.AutoReconnect()
            launched, checks, events = [], [], []
            route = {key: (path, port, os.getpid())}

            def launch(client):
                child = clients.launch_client(client, path, port)
                worker.track(client, child, path)
                launched.append(child)

            launch(key)
            stop(launched[0])
            self.assertEqual(launched[0].returncode, 0)
            updated = start([str(path), "--updated"])
            end = time.monotonic() + 7
            while len(launched) == 1 and time.monotonic() < end:
                worker.poll(route, checks.append, launch, lambda c, msg: events.append(msg))
                time.sleep(0.05)
            self.assertEqual(len(launched), 2, (events, updated.poll()))
            self.assertEqual(updated.wait(timeout=1), 0)
            self.assertEqual(checks, [key, key])
            self.assertIn("已请求正常关闭", events[0])
            self.assertIn("重新启动", events[-1])
            self.assertIs(worker._tracked[key].process, launched[-1])
            args = worker._api.arguments(int(launched[-1]._handle))
            self.assertEqual(args, [f"--proxy-server=http://127.0.0.1:{port}"])
            stop(launched[-1])
            self.assertEqual(launched[-1].returncode, 0)
        self.assertFalse(Path(folder).exists())
