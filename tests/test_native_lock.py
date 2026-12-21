"""Inspect the compiled guard without opening a WFP engine or asking for elevation."""
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]

# Compile our own entry point alongside the production sources. All filter
# conditions are inspected in memory, before the native installation step.
PROBE = r"""
using System;
using System.Diagnostics;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

class Probe {
    const BindingFlags Hidden = BindingFlags.Instance | BindingFlags.NonPublic;
    const string Sid = "S-1-5-21-101-202-303-1001";
    const string V4 = "c38d57d1-05a7-4c33-904f-7fbceee60e82", V6 = "4a72393b-319f-44bc-84c3-ba54dcb3b6b4";
    const string App = "d78e1e87-8644-4ea5-9437-d809ecefc971", User = "af043a0a-b34d-4f86-979c-c90371af6e66";
    const string Remote = "b235ae9a-1d64-49b8-a44c-5ff3d9095045", Protocol = "3971ef2b-623e-4f9a-8cb1-6e79b806b9a7";
    const string Port = "c35a604d-d22b-4e1a-91b4-68f674ee674b";

    static void Require(bool ok, string label) { if (!ok) throw new Exception(label); }
    static Type Nested(string name) { return typeof(AntiWallGuard).GetNestedType(name, BindingFlags.NonPublic); }
    static object Field(object obj, string name) { return obj.GetType().GetField(name).GetValue(obj); }
    static IntPtr Value(object value, uint type) {
        Require((uint)Field(value, "Type") == type, "wrong FWP value type");
        return (IntPtr)Field(value, "Data");
    }
    static IntPtr Condition(Array rules, string guid, uint match, uint type) {
        object rule = rules.Cast<object>().Single(r => (Guid)Field(r, "Field") == new Guid(guid));
        Require((uint)Field(rule, "Match") == match, "wrong comparison for " + guid);
        return Value(Field(rule, "Value"), type);
    }
    static void Check6(IntPtr address, string expected) {
        var bytes = new byte[16];
        Marshal.Copy(address, bytes, 0, 16);
        Require(new IPAddress(bytes).Equals(IPAddress.Parse(expected)), "expected " + expected);
    }
    static void CheckLegacy(Array rules, int slot) {
        switch (slot) {
            case 0: Require(Condition(rules, Remote, 2, 3).ToInt64() == 0x7f000000, "below 127/8"); break;
            case 1: Require(Condition(rules, Remote, 1, 3).ToInt64() == 0x7fffffff, "above 127/8"); break;
            case 2: Check6(Condition(rules, Remote, 0, 11), "::"); break;
            case 3:
                var range = Marshal.PtrToStructure(Condition(rules, Remote, 5, 258), Nested("Range"));
                Check6(Value(Field(range, "Low"), 11), "::2");
                Check6(Value(Field(range, "High"), 11), "::ffff:126.255.255.255");
                break;
            case 4: Check6(Condition(rules, Remote, 1, 11), "::ffff:127.255.255.255"); break;
        }
    }
    static string AddressKey(object value, int slot) {
        if(slot==0) return Value(value,3).ToInt64().ToString("X8");
        var bytes=new byte[16];
        Marshal.Copy(Value(value,11), bytes,0,16);
        return BitConverter.ToString(bytes).Replace("-","");
    }
    static void CheckNetwork() {
        Type group=Nested("Group");
        var image=new IntPtr(654321);
        using(var target=(IDisposable)Activator.CreateInstance(group,IntPtr.Zero,"codex",Sid))
        using(var arena=(IDisposable)Activator.CreateInstance(Nested("Arena"),true)) {
            group.GetField("Locked",Hidden).SetValue(target,true);
            var method=group.GetMethod("NetworkConditions",Hidden);
            var local=new[]{"0.0.0.0","10.0.0.1","10.255.255.255","100.64.0.1","100.127.255.255",
                "127.0.0.1","127.255.255.255","169.254.2.8","172.16.0.1","172.31.255.255",
                "192.168.0.1","192.168.255.255","224.0.0.251","239.255.255.250","255.255.255.255"};
            var internet=new[]{"1.1.1.1","9.255.255.255","11.0.0.0","100.63.255.255","100.128.0.0",
                "128.0.0.1","169.253.255.255","169.255.0.0","172.15.255.255","172.32.0.0",
                "192.167.255.255","192.169.0.0","223.255.255.255"};
            for(int slot=0;slot<2;slot++) {
                var raw=method.Invoke(target,new object[]{@"C:\Codex\codex.exe",slot,image,arena});
                var spans=new List<Tuple<string,string,int>>();
                foreach(Array rules in (System.Collections.IEnumerable)raw) {
                    Require(Condition(rules,App,0,12)==image,"missing exact image");
                    Require(Condition(rules,User,0,14)!=IntPtr.Zero,"missing user");
                    var range=Marshal.PtrToStructure(Condition(rules,Remote,5,258),Nested("Range"));
                    var protocol=Condition(rules,Protocol,0,1).ToInt32();
                    int port=protocol==17 ? 0 : Condition(rules,Port,0,2).ToInt32();
                    Require((protocol==17 && rules.Length==4) ||
                        (protocol==6 && rules.Length==5 && (port==53 || port==853)),"unexpected restriction");
                    spans.Add(Tuple.Create(AddressKey(Field(range,"Low"),slot),AddressKey(Field(range,"High"),slot),port));
                }
                Action<string,bool> check=(ip,block)=>{
                    string key=BitConverter.ToString(IPAddress.Parse(ip).GetAddressBytes()).Replace("-","");
                    int[] ports=spans.Where(t=>String.CompareOrdinal(t.Item1,key)<=0 &&
                        String.CompareOrdinal(key,t.Item2)<=0).Select(t=>t.Item3).OrderBy(p=>p).ToArray();
                    Require(ports.SequenceEqual(block ? new[]{0,53,853} : new int[0]),ip);
                };
                foreach(string prefix in slot==0 ? new[]{""} : new[]{"::ffff:", "64:ff9b::"}) {
                    foreach(string ip in local) check(prefix+ip,false);
                    foreach(string ip in internet) check(prefix+ip,true);
                }
                if(slot==1) {
                    foreach(string ip in new[]{"::","::1","fe80::1","fc00::1","fd12::2","ff02::fb"}) check(ip,false);
                    check("2001:4860:4860::8888",true);
                    check("2606:4700:4700::1111",true);
                }
            }
        }
    }
    static void CheckRules(bool locked, int port) {
        Type group = Nested("Group");
        object target = Activator.CreateInstance(group, IntPtr.Zero, "antigravity", Sid);
        group.GetField("Locked", Hidden).SetValue(target, locked);
        int slots = (int)group.GetProperty("Slots", Hidden).GetValue(target, null);
        Require(slots == (locked ? 2 : 5), "unexpected static policy count");
        IntPtr image = new IntPtr(12345);
        using (var arena = (IDisposable)Activator.CreateInstance(Nested("Arena"), true)) {
            for (int slot = 0; slot < (port == 0 ? slots : 3); slot++) {
                Guid layer = (Guid)group.GetMethod("Layer", Hidden).Invoke(target, new object[]{slot});
                Require(layer == new Guid(slot < (locked ? 1 : 2) ? V4 : V6), "wrong connect layer");
                var rules = (Array)group.GetMethod("Conditions", Hidden).Invoke(target, new object[]{slot,image,arena,port});
                Require(rules.Length == (!locked ? 3 : port == 0 ? 2 : 5), "unexpected restriction or missing condition");
                Require(Condition(rules, App, 0, 12) == image, "wrong application");
                var blob = Marshal.PtrToStructure(Condition(rules, User, 0, 14), Nested("Blob"));
                byte[] bytes = new byte[(uint)Field(blob, "Size")];
                Marshal.Copy((IntPtr)Field(blob, "Data"), bytes, 0, bytes.Length);
                var acl = new RawSecurityDescriptor(bytes, 0).DiscretionaryAcl;
                var ace = (CommonAce)acl[0];
                Require(acl.Count == 1 && ace.SecurityIdentifier.Value == Sid &&
                        ace.AceQualifier == AceQualifier.AccessAllowed && ace.AccessMask == 1, "wrong user");
                if (!locked) CheckLegacy(rules, slot);
                if (port == 0) continue;
                Require(Condition(rules, Protocol, 0, 1).ToInt64() == 6, "not TCP");
                Require(Condition(rules, Port, 0, 2).ToInt64() == port, "wrong destination port");
                if (slot == 0) Require(Condition(rules, Remote, 0, 3).ToInt64() == 0x7f000001, "not 127.0.0.1");
                else Check6(Condition(rules, Remote, 0, 11), slot == 1 ? "::1" : "::ffff:127.0.0.1");
            }
        }
    }

    static void CheckStore(string client, string path, string suffix) {
        var method=typeof(AntiWallGuard).GetMethod("BlockTargets", BindingFlags.Static|BindingFlags.NonPublic);
        var blocks=(string[])method.Invoke(null,new object[]{client,path,new[]{path}});
        Require(blocks[0]==path,"missing exact image");
        if(suffix=="-") {
            Require(blocks.Length==1,"cross-installation filter");
            return;
        }
        Type group=Nested("Group");
        object target=Activator.CreateInstance(group,IntPtr.Zero,client,Sid);
        group.GetField("Locked",Hidden).SetValue(target,true);
        var conditions=group.GetMethod("TargetConditions",Hidden);
        string prefix="@store:"+suffix;
        Require(blocks.Skip(1).All(p=>p.StartsWith(prefix,StringComparison.Ordinal)),"foreign publisher");
        Require(blocks.Contains(prefix+client+".exe"),"no main executable");
        if(client=="codex") Require(blocks.Contains(prefix+"chatgpt.exe") &&
              blocks.Contains(prefix+@"resources\codex.exe"), "codex close-over");
        else Require(blocks.Contains(prefix+@"resources\claude-ssh-proxy.exe"),"claude close-over");
        using(var arena=(IDisposable)Activator.CreateInstance(Nested("Arena"),true)) {
            foreach(string item in blocks.Skip(1)) {
                for(int slot=0;slot<2;slot++) {
                    var rules=(Array)conditions.Invoke(target,new object[]{item,slot,IntPtr.Zero,arena,0});
                    Require(rules.Length==2,"unexpected carve-out");
                    Condition(rules,User,0,14);
                    var blob=Marshal.PtrToStructure(Condition(rules,App,11,12),Nested("Blob"));
                    var bytes=new byte[(uint)Field(blob,"Size")];
                    Marshal.Copy((IntPtr)Field(blob,"Data"),bytes,0,bytes.Length);
                    string end=Encoding.Unicode.GetString(bytes);
                    Require(end==item.Substring(7).ToLowerInvariant()+"\0","invalid app id suffix");
                    Require(!(@"C:\Rider\codex.exe"+"\0").EndsWith(end,StringComparison.Ordinal),"foreign exe");
                }
                bool rejected=false;
                try { conditions.Invoke(target,new object[]{item,0,IntPtr.Zero,arena,17899}); }
                catch(TargetInvocationException e) { rejected=e.InnerException is System.IO.InvalidDataException; }
                Require(rejected,"store suffix used to allow traffic");
            }
        }
    }
    static void CheckListeners(bool core, int occupied) {
        var proc = Process.GetCurrentProcess();
        string sid = WindowsIdentity.GetCurrent().User.Value;
        long start = proc.StartTime.ToUniversalTime().ToFileTimeUtc();
        var app = new[]{proc.MainModule.FileName.ToUpperInvariant()};
        var self = new TcpListener(IPAddress.Loopback, 0);
        var overlap = new TcpListener(IPAddress.Loopback, occupied);
        var six = Socket.OSSupportsIPv6 ? new TcpListener(IPAddress.IPv6Loopback, 0) : null;
        try {
            self.Start();
            int port = ((IPEndPoint)self.LocalEndpoint).Port;
            overlap.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            overlap.Start();
            if (six != null) six.Start();
            int other = six == null ? 0 : ((IPEndPoint)six.LocalEndpoint).Port;
            int[] v4, v6;
            AntiWallListeners.Find(app, sid, proc.SessionId, core ? port : 0, proc.Id, start, out v4, out v6);
            Require(v4.SequenceEqual(new[]{port}), "foreign, shared, or missing v4 listener");
            Require(v6.SequenceEqual(core || six == null ? new int[0] : new[]{other}), "wrong v6 listener");
            AntiWallListeners.Find(app, sid, proc.SessionId, port, proc.Id, core ? start + 1 : start, out v4, out v6);
            Require(v4.Length == 0, "reserved port accepted without exact core identity");
            AntiWallListeners.Find(core ? app : new string[0], sid, proc.SessionId, core ? port : 0,
                                   core ? proc.Id + 1 : proc.Id, start, out v4, out v6);
            Require(v4.Length + v6.Length == 0, "wrong executable or core PID");
            AntiWallListeners.Find(app, "S-1-5-7", proc.SessionId, core ? port : 0, proc.Id, start, out v4, out v6);
            Require(v4.Length + v6.Length == 0, "foreign user");
            AntiWallListeners.Find(app, sid, proc.SessionId + 1, core ? port : 0, proc.Id, start, out v4, out v6);
            Require(v4.Length + v6.Length == 0, "foreign session");
            self.Stop();
            AntiWallListeners.Find(app, sid, proc.SessionId, core ? port : 0, proc.Id, start, out v4, out v6);
            Require(v4.Length == 0, "stale listener");
        } finally {
            self.Stop(); overlap.Stop();
            if (six != null) six.Stop();
        }
    }
    static int Main(string[] args) {
        try {
            const BindingFlags hiddenStatic=BindingFlags.Static|BindingFlags.NonPublic;
            if (args[0] == "cache") {
                var match=typeof(AntiWallGuard).GetMethod("CachedCodexImage", hiddenStatic);
                foreach (string path in args.Skip(3))
                    Require((bool)match.Invoke(null,new object[]{args[1],path})==bool.Parse(args[2]),"cache boundary");
            }
            else if (args[0] == "validate") {
                var check=typeof(AntiWallGuard).GetMethod("ValidPaths", hiddenStatic);
                check.Invoke(null,new object[]{args[1],args.Skip(2).ToArray()});
            }
            else if (args[0] == "store") CheckStore(args[1],args[2],args[3]);
            else if (args[0] == "retire") {
                Type group=Nested("Group");
                using(var target=(IDisposable)Activator.CreateInstance(group,IntPtr.Zero,args[1],Sid)) {
                    var capture=group.GetMethod("Capture",Hidden);
                    var current=new Dictionary<string,IntPtr>();
                    capture.Invoke(target,new object[]{args[1],args[2],new[]{args[2]},current});
                    var old=current[args[2]];
                    File.Delete(args[2]); // The test supplies an owned temporary fixture only.
                    Require((IntPtr)group.GetMethod("GetId",Hidden).Invoke(target,new object[]{args[2]})==old,
                            "lost id during installer file gap");
                    var denies=(string[])capture.Invoke(target,new object[]{args[1],args[3],new[]{args[3]},current});
                    Require(denies.Contains(args[2]) && denies.Contains(args[3]),"lost retired block");
                    Require(current.Count==1 && current.ContainsKey(args[3]),"retired program has a grant");
                }
            }
            else if (args[0] == "rotate") {
                var rotate=typeof(AntiWallGuard).GetMethod("ReadUpdate",hiddenStatic);
                var data=Encoding.UTF8.GetBytes(String.Join("\n",args.Skip(4)));
                object[] request={args[1],args[2],data,null};
                bool ok=false;
                try {
                    var result=(string[])rotate.Invoke(null,request);
                    Require((string)request[3]==args[4] && result.Contains(args[4]),"wrong entry");
                    ok=true;
                } catch(TargetInvocationException e) {
                    if(!(e.InnerException is ArgumentException)) throw;
                }
                Require(ok==bool.Parse(args[3]),"unexpected update acceptance");
            }
            else if (args[0] == "network") CheckNetwork();
            else if (args[0] == "rules") CheckRules(bool.Parse(args[1]), int.Parse(args[2]));
            else CheckListeners(args[0] == "core", int.Parse(args[1]));
            return 0;
        } catch (Exception ex) { Console.Error.WriteLine(ex); return 1; }
    }
}
"""


@unittest.skipUnless(os.name == "nt", "Windows x64 and .NET Framework required")
class NativeLockTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        compiler = Path(os.environ["SystemRoot"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
        if not compiler.is_file():
            raise unittest.SkipTest("x64 .NET Framework compiler not available")
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        folder = Path(temp.name)
        (folder / "Probe.cs").write_text(PROBE, encoding="utf-8")
        cls.client = folder / "Probe.exe"
        cls.core = folder / "AntiWall.Core.exe"
        subprocess.run([compiler, "/nologo", "/platform:x64", "/target:exe", "/main:Probe",
                        "/out:Probe.exe", ROOT / "AntiWallGuard.cs", ROOT / "AntiWallListeners.cs", "Probe.cs"],
                       check=True, cwd=folder, timeout=30, creationflags=subprocess.CREATE_NO_WINDOW)
        shutil.copyfile(cls.client, cls.core)

    def probe(self, image, *args):
        subprocess.run([image, *args], cwd=image.parent, check=True, timeout=15,
                       creationflags=subprocess.CREATE_NO_WINDOW)

    def test_network_scope_public_udp_and_dns_only_with_local_exclusions(self):
        self.probe(self.client, "network")

    def test_static_lock_covers_all_destinations_for_app_and_user(self):
        self.probe(self.client, "rules", "true", "0")

    def test_cross_version_denies_are_scoped_and_cannot_become_permits(self):
        store = Path(r"C:\Program Files\WindowsApps")
        for client, name, publisher, image in (
                ("claude", "Claude", "pzs8sxrjxfjjc", "Claude.exe"),
                ("codex", "OpenAI.Codex", "2p2nqsd0c76g0", "ChatGPT.exe")):
            main = store / f"{name}_1.2.3.4_x64__{publisher}/app" / image
            self.probe(self.client, "store", client, str(main), f"__{publisher}\\app\\")
            self.probe(self.client, "store", client, str(main).replace(publisher, "other"), "-")
        self.probe(self.client, "store", "antigravity", r"C:\Apps\Antigravity\Antigravity.exe", "-")

    def test_native_rotation_validates_main_and_helpers_again(self):
        with tempfile.TemporaryDirectory() as folder:
            for client, name, publisher, image, helper in (
                    ("claude", "Claude", "pzs8sxrjxfjjc", "Claude.exe", "claude-ssh-broker.exe"),
                    ("codex", "OpenAI.Codex", "2p2nqsd0c76g0", "ChatGPT.exe", "codex.exe")):
                root = Path(folder).resolve() / "WindowsApps"
                old = root / f"{name}_1.0.0.0_x64__{publisher}/app" / image
                new = root / f"{name}_2.0.0.0_x64__{publisher}/app" / image
                valid = new.parent / "resources" / helper
                invalid = new.parent / "resources/unrelated.exe"
                other = root.parent / client / f"{client}.exe"
                for main in (new, other):
                    (main.parent / "resources").mkdir(parents=True)
                    (main.parent / "resources/app.asar").touch()
                    main.touch()
                valid.touch()
                invalid.touch()
                old.parent.mkdir(parents=True)
                old.touch()
                self.probe(self.client, "retire", client, str(old), str(new))
                self.probe(self.client, "rotate", client, str(old), "true", str(new), str(valid))
                self.probe(self.client, "rotate", client, str(old), "false", str(new))
                self.probe(self.client, "rotate", client, str(old), "false", str(new), str(invalid))
                self.probe(self.client, "rotate", client, str(old), "false", str(other))

    def test_temporary_exceptions_are_exact_loopback_tcp_endpoints(self):
        self.probe(self.client, "rules", "true", "52739")

    def test_ordinary_mode_preserves_loopback_exclusions(self):
        self.probe(self.client, "rules", "false", "0")

    def test_native_codex_cache_allowlist_matches_python(self):
        from antigravity_guard_targets import _CUA_FILES
        root = self.client.parent
        cache = root / "OpenAI/Codex/runtimes/cua_node"
        folder = cache / "1234567890aBCDEF/bin"
        self.probe(self.client, "cache", str(root), "true", *(str(folder / name) for name in _CUA_FILES))
        self.probe(self.client, "cache", str(root), "false", str(folder / "other/node_repl.exe"),
                   str(cache / "latest/bin/node.exe"), str(cache / "0a1b2c3d4e5f67890/bin/node.exe"),
                   str(folder / "pwsh.exe"), str(root / "Rider/node_repl.exe"),
                   str(folder / "node_modules/@oai/sky/bin/windows/other.exe"))

    def test_native_desktop_helpers_are_accepted_without_opening_wfp(self):
        from antigravity_guard_targets import guard_targets, _HELPERS
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, LOCALAPPDATA=folder, APPDATA=folder):
            for client, rels in _HELPERS.items():
                root = Path(folder).resolve() / client
                main = root / (client + ".exe")
                for name in (*rels, "resources/app.asar", main.name):
                    path = root / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.touch()
                self.probe(self.client, "validate", client, *map(str, guard_targets(client, main)))

    def test_listener_identity_and_shared_port_conflicts(self):
        # The parent owns one loopback socket. The fixture shares that port
        # using SO_REUSEADDR and must not consider it a private IPC channel.
        with socket.socket() as parent:
            parent.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            parent.bind(("127.0.0.1", 0))
            parent.listen()
            for mode, image in (("client", self.client), ("core", self.core)):
                with self.subTest(mode=mode):
                    self.probe(image, mode, str(parent.getsockname()[1]))
