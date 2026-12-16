"""Exercise the real Windows pipe in an ordinary user process, never via SCM."""

import _winapi
import os
from pathlib import Path
import subprocess
import tempfile
import time
from unittest import TestCase
from unittest.mock import patch
import uuid

import antigravity_tun_service as service


_ROOT = Path(__file__).resolve().parents[1]
_HOST = """
using System;
using System.Reflection;
using System.Security.Principal;
using System.Threading;
internal static class ServiceBuild {
    internal const string Version="1.1.0", WorkerHash="", CoreHash="", CountryHash="", GeoHash="";
}
internal static class PipeTest {
    public static int Main() {
        var sid=WindowsIdentity.GetCurrent().User;
        var broker=new AntiWallService();
        var flags=BindingFlags.Instance | BindingFlags.NonPublic;
        var type=broker.GetType();
        type.GetField("owner",flags).SetValue(broker,sid);
        var stop=(ManualResetEvent)type.GetField("stopping",flags).GetValue(broker);
        var pipe=AntiWallService.CreatePipe(sid);
        var thread=new Thread(()=>type.GetMethod("Serve",flags).Invoke(broker,new object[]{pipe}));
        thread.IsBackground=true;
        thread.Start();
        Console.WriteLine("ready");
        Console.ReadLine();
        stop.Set();
        return thread.Join(8000) ? 0 : 8;
    }
}
"""

_DUMMY = """
using System;
using System.IO;
internal static class StdinProbe {
    public static void Main() {
        string request = Console.ReadLine();
        File.WriteAllText("received.txt", request);
        System.Threading.Thread.Sleep(20000);
    }
}
"""


class ServicePipeTests(TestCase):
    def test_authenticated_local_pipe_disconnect_timeout_and_shutdown(self):
        csc = Path(os.environ['SystemRoot']) / 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            name = 'AntiWall.test.' + uuid.uuid4().hex
            source = (_ROOT / 'AntiWallService.cs').read_text('utf-8')
            self.assertEqual(source.count('AntiWall.TunService.v1'), 1)
            source = source.replace("Path.Combine(ServiceSetup.Root, relative)",
                                    "Path.Combine(AppDomain.CurrentDomain.BaseDirectory, relative)")
            source = source.replace("WorkingDirectory = ServiceSetup.Root",
                                    "WorkingDirectory = AppDomain.CurrentDomain.BaseDirectory")
            self.assertNotIn('ServiceSetup.Root',source)
            (directory / 'Server.cs').write_text(source.replace('AntiWall.TunService.v1', name), encoding='utf-8')
            (directory / 'Test.cs').write_text(_HOST, encoding='utf-8')
            (directory / "runtime").mkdir()
            (directory / "Probe.cs").write_text(_DUMMY, encoding='utf-8')
            subprocess.run([str(csc), '/nologo', '/platform:x64', '/out:AntiWall.TunWorker.exe', 'Probe.cs'],
                           cwd=directory, timeout=16, creationflags=subprocess.CREATE_NO_WINDOW, check=True)
            exe = directory / 'test.exe'
            subprocess.run([str(csc), '/nologo', '/platform:x64', '/r:System.ServiceProcess.dll',
                            '/main:PipeTest', '/out:' + str(exe), 'Test.cs', 'Server.cs',
                            str(_ROOT / 'AntiWallServiceSetup.cs')], cwd=directory, timeout=16,
                           creationflags=subprocess.CREATE_NO_WINDOW, check=True)
            with subprocess.Popen([str(exe)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  creationflags=subprocess.CREATE_NO_WINDOW) as child, \
                    patch.object(service, '_service_pid', return_value=child.pid), \
                    patch.object(service, '_PIPE', '\\\\.\\pipe\\' + name):
                try:
                    # Zero is a status request. Never send a real TUN startup command here.
                    service._request(child.pid)
                    with self.assertRaisesRegex(RuntimeError, "身份校验"):
                        service._request(child.pid + 1)
                    service._request(child.pid)
                    with self.assertRaisesRegex(RuntimeError, "服务协议"):
                        service._request(child.pid, 10)
                    _winapi.WaitNamedPipe(service._PIPE, 2000)
                    handle = _winapi.CreateFile(service._PIPE, 0x100003, 0, 0, _winapi.OPEN_EXISTING,
                                                _winapi.FILE_FLAG_OVERLAPPED | 0x110000, 0)
                    try:
                        time.sleep(1.8)  # Timeout an incomplete request and exercise CancelIoEx.
                    finally:
                        _winapi.CloseHandle(handle)
                    for _ in range(5):
                        service._request(child.pid)
                    # Only the inert stand-in receives the nonce. No adapter
                    # or socket is ever created by that process.
                    nonce = os.urandom(32)
                    service._request(child.pid, 41001, nonce)
                    reply = directory / 'received.txt'
                    for _ in range(40):
                        if reply.is_file() and reply.stat().st_size:
                            break
                        time.sleep(.05)
                    self.assertEqual(reply.read_text("utf-8-sig"), f"{os.getpid()} 41001 {nonce.hex()}")
                    with self.assertRaisesRegex(RuntimeError, "已有 TUN"):
                        service._request(child.pid, 41002, os.urandom(32))
                finally:
                    try:
                        out, err = child.communicate(b'\n', timeout=10)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.communicate()
                        raise
                    self.assertEqual(child.returncode, 0, (out, err.decode(errors='replace')[:700]))
