using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

// Built for x64 .NET Framework. All network policy is scoped to one client AND one
// Windows user. Only the small set/remove operation runs with administrator rights.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
internal static class AntiWallGuard
{
    const string Dll = "fwpuclnt.dll";
    const string Header = "Anti.Wall/1\n";
#if GUARD_SMOKE
    const string Namespace = "Anti.Wall-WFP-test-31235dd1/";
#else
    const string Namespace = "Anti.Wall-WFP-36993246/";
#endif
    const uint MissingProvider = 0x80320005, MissingFilter = 0x80320003;
    const uint Block = 0x1001, Persistent = 1, DisabledFilter = 0x20;
    static readonly Guid App = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
    static readonly Guid User = new Guid("af043a0a-b34d-4f86-979c-c90371af6e66");
    static readonly Guid Remote = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    static readonly Guid V4 = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    static readonly Guid V6 = new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    const int Slots = 5;

    [StructLayout(LayoutKind.Sequential)] struct Display { public IntPtr Name, Description; }
    [StructLayout(LayoutKind.Sequential)] struct Blob { public uint Size; public IntPtr Data; }
    [StructLayout(LayoutKind.Sequential)] struct Provider {
        public Guid Key; public Display Display; public uint Flags; public Blob Data; public IntPtr Service;
    }
    [StructLayout(LayoutKind.Sequential)] struct Sublayer {
        public Guid Key; public Display Display; public uint Flags; public IntPtr Provider; public Blob Data; public ushort Weight;
    }
    [StructLayout(LayoutKind.Sequential)] struct Value { public uint Type; public IntPtr Data; }
    [StructLayout(LayoutKind.Sequential)] struct Range { public Value Low, High; }
    [StructLayout(LayoutKind.Sequential)] struct Condition { public Guid Field; public uint Match; public Value Value; }
    [StructLayout(LayoutKind.Sequential)] struct Action { public uint Type; public Guid Key; }
    [StructLayout(LayoutKind.Explicit, Size=16)] struct Context { [FieldOffset(0)] public ulong Raw; }
    [StructLayout(LayoutKind.Sequential)] struct Filter {
        public Guid Key; public Display Display; public uint Flags; public IntPtr Provider; public Blob Data;
        public Guid Layer, Sublayer; public Value Weight; public uint Count; public IntPtr Conditions;
        public Action Action; public Context Context; public IntPtr Reserved; public ulong Id; public Value EffectiveWeight;
    }
    [DllImport(Dll)] static extern uint FwpmEngineOpen0(IntPtr server, uint auth, IntPtr id, IntPtr session, out IntPtr engine);
    [DllImport(Dll)] static extern uint FwpmEngineClose0(IntPtr engine);
    [DllImport(Dll)] static extern uint FwpmTransactionBegin0(IntPtr engine, uint flags);
    [DllImport(Dll)] static extern uint FwpmTransactionCommit0(IntPtr engine);
    [DllImport(Dll)] static extern uint FwpmTransactionAbort0(IntPtr engine);
    [DllImport(Dll)] static extern uint FwpmProviderAdd0(IntPtr engine, ref Provider value, IntPtr sd);
    [DllImport(Dll)] static extern uint FwpmProviderGetByKey0(IntPtr engine, ref Guid key, out IntPtr result);
    [DllImport(Dll)] static extern uint FwpmProviderDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport(Dll)] static extern uint FwpmSubLayerAdd0(IntPtr engine, ref Sublayer value, IntPtr sd);
    [DllImport(Dll)] static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport(Dll)] static extern uint FwpmFilterAdd0(IntPtr engine, ref Filter filter, IntPtr sd, out ulong id);
    [DllImport(Dll)] static extern uint FwpmFilterGetByKey0(IntPtr engine, ref Guid key, out IntPtr result);
    [DllImport(Dll)] static extern uint FwpmFilterDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport(Dll, CharSet=CharSet.Unicode)] static extern uint FwpmGetAppIdFromFileName0(string file, out IntPtr blob);
    [DllImport(Dll)] static extern void FwpmFreeMemory0(ref IntPtr data);

    sealed class WfpError : Exception {
        internal readonly uint Code;
        internal WfpError(string op, uint code) : base(op + ": 0x" + code.ToString("X8")) { Code=code; }
    }
    static void Ok(uint code, string op) { if (code != 0) throw new WfpError(op,code); }
    static T Read<T>(IntPtr p) where T : struct { return (T)Marshal.PtrToStructure(p,typeof(T)); }
    static Guid Key(string name) {
        using (var sha=SHA256.Create()) return new Guid(sha.ComputeHash(Encoding.UTF8.GetBytes(Namespace + name)).Take(16).ToArray());
    }
    static byte[] Data(Blob b) {
        if (b.Size > 1024*1024 || (b.Size != 0 && b.Data == IntPtr.Zero)) throw new InvalidDataException();
        var output=new byte[b.Size]; if (output.Length>0) Marshal.Copy(b.Data,output,0,output.Length); return output;
    }
    sealed class Arena : IDisposable {
        readonly List<IntPtr> objects = new List<IntPtr>();
        public IntPtr Alloc(int size) { var p=Marshal.AllocHGlobal(size); objects.Add(p); return p; }
        public IntPtr Struct<T>(T value) where T:struct {
            var p=Alloc(Marshal.SizeOf(typeof(T))); Marshal.StructureToPtr(value,p,false); return p;
        }
        public IntPtr Bytes(byte[] bytes) {
            var p=Alloc(bytes.Length); Marshal.Copy(bytes,0,p,bytes.Length); return p;
        }
        public IntPtr Text(string text) { var p=Marshal.StringToHGlobalUni(text); objects.Add(p); return p; }
        public Blob Blob(byte[] bytes) { return new Blob{Size=(uint)bytes.Length,Data=Bytes(bytes)}; }
        public void Dispose() { foreach(var p in objects) Marshal.FreeHGlobal(p); }
    }

    static string[] ValidPaths(string client, string[] paths) {
        if (paths.Length==0 || paths.Length>160) throw new ArgumentException("image count");
        foreach (string p in paths) {
            if (!Regex.IsMatch(p,@"^[A-Za-z]:\\") || !String.Equals(Path.GetFullPath(p),p,StringComparison.OrdinalIgnoreCase)
                || p.IndexOf(':',2)>=0 || !p.EndsWith(".exe",StringComparison.OrdinalIgnoreCase) || !File.Exists(p))
                throw new ArgumentException("local installed image required");
            for (string s=p; s!=null; s=Path.GetDirectoryName(s))
                if ((File.GetAttributes(s) & FileAttributes.ReparsePoint)!=0) throw new ArgumentException("redirected installation");
        }
        string root=Path.GetDirectoryName(paths[0]), main=Path.GetFileName(paths[0]).ToLowerInvariant();
        string name=Path.GetFileName(root);
        string local=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string roaming=Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        Func<string,string,bool> eq=(a,b)=>String.Equals(a,b,StringComparison.OrdinalIgnoreCase);
        bool standalone=eq(name,client) && main==client+".exe";
        string claudeRoot=Path.Combine(local,"AnthropicClaude");
        if (client=="claude" && main=="claude.exe")
            standalone |= eq(root,claudeRoot) || (eq(Path.GetDirectoryName(root),claudeRoot) && Regex.IsMatch(name,@"^app-\d+(?:\.\d+){1,3}(?:[-+][\w.-]+)?$"));
        var packageParent=Directory.GetParent(root);
        bool package=packageParent!=null && packageParent.Parent!=null && eq(packageParent.Parent.Name,"WindowsApps") && eq(name,"app") &&
            ((client=="claude" && main=="claude.exe" && Regex.IsMatch(packageParent.Name,@"^Claude_[\w.-]+__pzs8sxrjxfjjc$",RegexOptions.IgnoreCase)) ||
             (client=="codex" && (main=="chatgpt.exe" || main=="codex.exe") && Regex.IsMatch(packageParent.Name,@"^OpenAI\.Codex_[\w.-]+__2p2nqsd0c76g0$",RegexOptions.IgnoreCase)));
        if ((!standalone && !package) || (!File.Exists(Path.Combine(root,@"resources\app.asar")) &&
            !Directory.Exists(Path.Combine(root,@"resources\app")))) throw new ArgumentException("unknown desktop layout");
        string[] privateFiles=client=="antigravity" ? new[]{@"resources\bin\language_server.exe"} :
            client=="claude" ? new[]{@"resources\claude-ssh-broker.exe",@"resources\claude-ssh-proxy.exe",
                @"resources\cowork-svc.exe",@"resources\chrome-native-host.exe",@"resources\app.asar.unpacked\resources\github-mcp\github-mcp-server.exe"} :
            new[]{@"codex.exe",@"chrome_proxy.exe",@"resources\codex.exe",@"resources\codex-command-runner.exe",@"resources\codex-code-mode-host.exe",
                @"resources\cua_node\bin\node.exe",@"resources\cua_node\bin\node_repl.exe",
                @"resources\cua_node\bin\node_modules\@oai\cua\bin\windows\codex-computer-use.exe",
                @"resources\cua_node\bin\node_modules\@oai\cua\bin\windows\x64\codex-computer-use.exe",
                @"resources\cua_node\bin\node_modules\@oai\sky\bin\windows\swift\x64\codex-computer-use-swift.exe",
                @"resources\plugins\openai-bundled\plugins\chrome\extension-host\windows\x64\extension-host.exe"};
        var allowed=new HashSet<string>(privateFiles.Select(p=>Path.Combine(root,p)),StringComparer.OrdinalIgnoreCase);
        foreach (string p in paths.Skip(1)) {
            if (allowed.Contains(p)) continue;
            bool cached=client=="codex" && Regex.IsMatch(p,"^"+Regex.Escape(Path.Combine(local,@"OpenAI\Codex\bin"))+
                @"\\[a-f0-9]{16}\\(?:codex|codex-command-runner|codex-code-mode-host)\.exe$",RegexOptions.IgnoreCase);
            if (client=="claude") {
                var caches=new[]{Path.Combine(roaming,@"Claude\claude-code"),
                    Path.Combine(local,@"Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude\claude-code")};
                cached=caches.Any(c=>Regex.IsMatch(p,"^"+Regex.Escape(c)+@"\\\d+(?:\.\d+){2}(?:[-+][\w.-]+)?\\[0-9a-f]{12,64}\\claude\.exe$",RegexOptions.IgnoreCase));
            }
            if (!cached) throw new ArgumentException("unknown private helper");
        }
        return paths.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x=>x,StringComparer.OrdinalIgnoreCase).ToArray();
    }

    sealed class Group {
        readonly IntPtr engine;
        readonly string id, label, sid;
        Guid provider, sublayer;
        readonly byte[] userDescriptor;
        static readonly UTF8Encoding StrictUtf8=new UTF8Encoding(false,true);
        public Group(IntPtr e, string client, string owner) {
            engine=e; sid=owner; id=owner+"/"+client; label="Anti.Wall / "+client+" / "+sid;
            provider=Key(id+"/provider"); sublayer=Key(id+"/sublayer");
            // ALE_USER_ID matches tokens with FWP_ACTRL_MATCH_FILTER access to this descriptor.
            var descriptor=new RawSecurityDescriptor("O:"+sid+"G:"+sid+"D:(A;;0x1;;;"+sid+")");
            userDescriptor=new byte[descriptor.BinaryLength]; descriptor.GetBinaryForm(userDescriptor,0);
        }
        Guid FilterKey(string path,int slot) { return Key(id+"/"+path.ToUpperInvariant()+"/"+slot); }
        public string[] Manifest() {
            IntPtr p; uint status=FwpmProviderGetByKey0(engine,ref provider,out p);
            if (status==MissingProvider) return null;
            Ok(status,"provider read");
            try {
                Provider item=Read<Provider>(p);
                if (Marshal.PtrToStringUni(item.Display.Name)!=label || (item.Flags & Persistent)==0)
                    throw new InvalidDataException("unrecognized policy owner");
                string text=StrictUtf8.GetString(Data(item.Data));
                if (!text.StartsWith(Header,StringComparison.Ordinal)) throw new InvalidDataException("unrecognized manifest");
                return text.Substring(Header.Length).Split('\n');
            } finally { FwpmFreeMemory0(ref p); }
        }
        static IntPtr GetId(string path) { IntPtr p; Ok(FwpmGetAppIdFromFileName0(path,out p),"image id"); return p; }
        static Value Address6(string ip,Arena a) { return new Value{Type=11,Data=a.Bytes(IPAddress.Parse(ip).GetAddressBytes())}; }
        static Condition RemoteCondition(int slot,Arena a) {
            // V4 excludes 127/8. V6 excludes both ::1 and ::ffff:127.0.0.0/104 so
            // that clients using IPv4-mapped addresses can reach the same proxy.
            var condition=new Condition{Field=Remote};
            switch(slot) {
                case 0: condition.Match=2; condition.Value=new Value{Type=3,Data=new IntPtr(0x7f000000L)}; break;
                case 1: condition.Match=1; condition.Value=new Value{Type=3,Data=new IntPtr(0x7fffffffL)}; break;
                case 2: condition.Match=0; condition.Value=Address6("::",a); break;
                case 3: condition.Match=5; condition.Value=new Value{Type=258,Data=a.Struct(new Range{
                    Low=Address6("::2",a),High=Address6("::ffff:126.255.255.255",a)})}; break;
                case 4: condition.Match=1; condition.Value=Address6("::ffff:127.255.255.255",a); break;
                default: throw new ArgumentOutOfRangeException("slot");
            }
            return condition;
        }
        Condition[] Conditions(int slot,IntPtr appId,Arena a) {
            return new[] {
                new Condition{Field=App,Value=new Value{Type=12,Data=appId}},
                new Condition{Field=User,Value=new Value{Type=14,Data=a.Struct(a.Blob(userDescriptor))}},
                RemoteCondition(slot,a)
            };
        }
        static bool SameValue(Value left,Value right) {
            if(left.Type!=right.Type) return false;
            if(left.Type==3) return unchecked((uint)left.Data.ToInt64())==unchecked((uint)right.Data.ToInt64());
            if(left.Data==IntPtr.Zero || right.Data==IntPtr.Zero) return false;
            if(left.Type==11) {
                var first=new byte[16]; var second=new byte[16];
                Marshal.Copy(left.Data,first,0,16); Marshal.Copy(right.Data,second,0,16);
                return first.SequenceEqual(second);
            }
            if(left.Type==258) {
                var first=Read<Range>(left.Data); var second=Read<Range>(right.Data);
                return SameValue(first.Low,second.Low) && SameValue(first.High,second.High);
            }
            return (left.Type==12 || left.Type==14) && Data(Read<Blob>(left.Data)).SequenceEqual(Data(Read<Blob>(right.Data)));
        }
        bool Matches(Filter filter, int slot,IntPtr appId,Arena a) {
            if (filter.Provider==IntPtr.Zero || Read<Guid>(filter.Provider)!=provider || filter.Sublayer!=sublayer ||
                filter.Layer!=(slot>=2?V6:V4) || filter.Count!=3 || filter.Action.Type!=Block ||
                (filter.Flags & (Persistent|DisabledFilter))!=Persistent || filter.Conditions==IntPtr.Zero) return false;
            // BFE may sort the conditions by layer field index.
            foreach(var need in Conditions(slot,appId,a)) {
                bool found=false;
                for (int i=0;i<3;i++) {
                    var actual=Read<Condition>(IntPtr.Add(filter.Conditions,i*Marshal.SizeOf(typeof(Condition))));
                    found=actual.Field==need.Field && actual.Match==need.Match && SameValue(actual.Value,need.Value);
                    if (found) break;
                }
                if (!found) return false;
            }
            return true;
        }
        public bool Verified(string[] paths) {
            foreach(string path in paths) {
                IntPtr appId=GetId(path);
                try {
                    for(int i=0;i<Slots;i++) {
                        var key=FilterKey(path,i); IntPtr p;
                        uint status=FwpmFilterGetByKey0(engine,ref key,out p);
                        if(status==MissingFilter) return false;
                        Ok(status,"filter read");
                        try { using(var a=new Arena()) if(!Matches(Read<Filter>(p),i,appId,a)) return false; }
                        finally { FwpmFreeMemory0(ref p); }
                    }
                } finally { FwpmFreeMemory0(ref appId); }
            }
            return true;
        }
        public void Remove(string[] paths) {
            foreach(string path in paths) for(int i=0;i<Slots;i++) {
                var key=FilterKey(path,i);
                uint code=FwpmFilterDeleteByKey0(engine,ref key);
                if(code!=MissingFilter) Ok(code,"filter remove");
            }
            uint result=FwpmSubLayerDeleteByKey0(engine,ref sublayer);
            if (result!=0x80320007) Ok(result,"sublayer remove");
            Ok(FwpmProviderDeleteByKey0(engine,ref provider),"provider remove");
        }
        public void Install(string[] paths) {
            using(var a=new Arena()) {
                var display=new Display{Name=a.Text(label)};
                var prov=new Provider{Key=provider,Display=display,Flags=Persistent,
                    Data=a.Blob(StrictUtf8.GetBytes(Header+String.Join("\n",paths)))};
                var access=new RawSecurityDescriptor("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;"+sid+")");
                var rights=new byte[access.BinaryLength]; access.GetBinaryForm(rights,0);
                IntPtr policyAccess=a.Bytes(rights);
                Ok(FwpmProviderAdd0(engine,ref prov,policyAccess),"provider add");
                var layer=new Sublayer{Key=sublayer,Provider=a.Struct(provider),Display=display,Flags=1,Weight=0x7000};
                Ok(FwpmSubLayerAdd0(engine,ref layer,policyAccess),"sublayer add");
                foreach(var path in paths) {
                    IntPtr appId=GetId(path);
                    try {
                        for (int slot=0;slot<Slots;slot++) using(var fields=new Arena()) {
                            var rules=Conditions(slot,appId,fields);
                            int size=Marshal.SizeOf(typeof(Condition)); var ptr=fields.Alloc(rules.Length*size);
                            for(int i=0;i<rules.Length;i++) Marshal.StructureToPtr(rules[i],IntPtr.Add(ptr,i*size),false);
                            var filter=new Filter{Key=FilterKey(path,slot),Display=new Display{Name=fields.Text("Anti.Wall / "+Path.GetFileName(path))},
                                Flags=Persistent,Provider=layer.Provider,Layer=slot>=2?V6:V4,Sublayer=sublayer,
                                Count=(uint)rules.Length,Conditions=ptr,Action=new Action{Type=Block}};
                            ulong filterId; Ok(FwpmFilterAdd0(engine,ref filter,policyAccess,out filterId),"filter add "+slot);
                        }
                    } finally { FwpmFreeMemory0(ref appId); }
                }
            }
        }
    }

    public static int Main(string[] args) {
        try {
            if(args.Length<3 || !new[]{"set","check","remove"}.Contains(args[0]) ||
                !new[]{"antigravity","claude","codex"}.Contains(args[1]) || !Environment.Is64BitProcess)
                throw new ArgumentException("operation/client/architecture");
            string op=args[0],client=args[1],sid=args[2];
            using(var identity=WindowsIdentity.GetCurrent())
                if(identity.User==null || identity.User.Value!=sid) throw new ArgumentException("different Windows user");
            string[] wanted=args.Skip(3).ToArray();
            if(op=="set" || wanted.Length>0) wanted=ValidPaths(client,wanted);
            if(op=="remove" && wanted.Length!=0) throw new ArgumentException("remove takes no image list");
            IntPtr engine; Ok(FwpmEngineOpen0(IntPtr.Zero,10,IntPtr.Zero,IntPtr.Zero,out engine),"engine open");
            try {
                var group=new Group(engine,client,sid);
                if(op=="check") {
                    // An ordinary Windows user can read our objects but cannot start an
                    // engine-wide read transaction. DACLs grant the owner read-only access.
                    var manifest=group.Manifest();
                    if(manifest==null) return 3;
                    if(wanted.Length==0) return 0;
                    if(!manifest.SequenceEqual(wanted,StringComparer.OrdinalIgnoreCase) || !group.Verified(wanted)) return 3;
                    var after=group.Manifest();
                    return after!=null && manifest.SequenceEqual(after,StringComparer.OrdinalIgnoreCase)?0:3;
                }
                Ok(FwpmTransactionBegin0(engine,0),"begin");
                bool committed=false;
                try {
                    var current=group.Manifest();
                    bool same=current!=null && current.SequenceEqual(wanted,StringComparer.OrdinalIgnoreCase);
                    if(op=="set" && same && group.Verified(wanted)) return 0;
                    if(current!=null) group.Remove(current);
                    if(op=="set") {
                        group.Install(wanted);
                        if(!group.Verified(wanted)) throw new InvalidDataException("filter verification");
                    }
                    Ok(FwpmTransactionCommit0(engine),"commit");
                    committed=true; return 0;
                } finally { if(!committed) FwpmTransactionAbort0(engine); }
            } finally { FwpmEngineClose0(engine); }
        } catch(WfpError e) {
            Console.Error.WriteLine(e.Message); return e.Code==5 || e.Code==0x80070005 ? 5:4;
        } catch(Exception e) {
            Console.Error.WriteLine(e.GetType().Name+": "+e.Message); return 4;
        }
    }
}
