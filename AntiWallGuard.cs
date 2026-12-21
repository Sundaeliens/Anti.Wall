using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

// Built for x64 .NET Framework. All network policy is scoped to one client AND one
// Windows user. The optional lock maintains loopback exceptions in a dynamic session.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
internal static class AntiWallGuard
{
    const string Dll = "fwpuclnt.dll";
    const string Header = "Anti.Wall/1\n";
    const string LockedHeader = "Anti.Wall/2-locked\n";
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
    static readonly Guid Port = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    static readonly Guid Protocol = new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    static readonly Guid V4 = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    static readonly Guid V6 = new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    const uint Permit=0x1002;

    [StructLayout(LayoutKind.Sequential)] struct Display { public IntPtr Name, Description; }
    [StructLayout(LayoutKind.Sequential)] struct Session {
        public Guid Key; public Display Display; public uint Flags, Timeout, Pid;
        public IntPtr Sid, Username; public int Kernel;
    }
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

    // Validate both packaged and cached CUA images independently of the UI.
    // Restrict every suffix, including node.exe, to this private runtime.
    static readonly string[] CuaFiles = {
        @"node.exe", @"node_repl.exe",
        @"node_modules\@oai\cua\bin\windows\codex-computer-use.exe",
        @"node_modules\@oai\cua\bin\windows\x64\codex-computer-use.exe",
        @"node_modules\@oai\sky\bin\windows\codex-computer-use.exe",
        @"node_modules\@oai\sky\bin\windows\swift\x64\codex-computer-use-swift.exe"
    };
    static bool CachedCodexImage(string local, string path) {
        string root=Path.Combine(local,@"OpenAI\Codex");
        if (Regex.IsMatch(path,"^"+Regex.Escape(Path.Combine(root,"bin"))+
            @"\\[a-f0-9]{16}\\(?:codex|codex-command-runner|codex-code-mode-host)\.exe$",RegexOptions.IgnoreCase)) return true;
        var runtime=Regex.Match(path,"^"+Regex.Escape(Path.Combine(root,@"runtimes\cua_node"))+
            @"\\[a-f0-9]{16}\\bin\\(.+)$",RegexOptions.IgnoreCase);
        return runtime.Success && CuaFiles.Contains(runtime.Groups[1].Value,StringComparer.OrdinalIgnoreCase);
    }
    static bool StoreRoot(string client,string root) {
        var parent=Directory.GetParent(root);
        return parent!=null && parent.Parent!=null &&
            parent.Parent.Name.Equals("WindowsApps",StringComparison.OrdinalIgnoreCase) &&
            Path.GetFileName(root).Equals("app",StringComparison.OrdinalIgnoreCase) &&
            ((client=="claude" && Regex.IsMatch(parent.Name,@"^Claude_[\w.-]+__pzs8sxrjxfjjc$",RegexOptions.IgnoreCase)) ||
             (client=="codex" && Regex.IsMatch(parent.Name,@"^OpenAI\.Codex_[\w.-]+__2p2nqsd0c76g0$",RegexOptions.IgnoreCase)));
    }
    static IEnumerable<string> PrivateImages(string client) {
        if(client=="antigravity") return new[]{@"resources\bin\language_server.exe",@"resources\bin\agy-desktop-helper.exe"};
        if(client=="claude") return new[]{@"resources\claude-ssh-broker.exe",@"resources\claude-ssh-proxy.exe",
            @"resources\cowork-svc.exe",@"resources\chrome-native-host.exe",@"resources\app.asar.unpacked\resources\github-mcp\github-mcp-server.exe"};
        return new[]{@"codex.exe",@"chrome_proxy.exe",@"resources\codex.exe",@"resources\codex-command-runner.exe",@"resources\codex-code-mode-host.exe",
            @"resources\plugins\openai-bundled\plugins\chrome\extension-host\windows\x64\extension-host.exe"}
            .Concat(CuaFiles.Select(s=>@"resources\cua_node\bin\"+s));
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
        bool package=StoreRoot(client,root) && (main==client+".exe" || (client=="codex" && main=="chatgpt.exe"));
        if ((!standalone && !package) || (!File.Exists(Path.Combine(root,@"resources\app.asar")) &&
            !Directory.Exists(Path.Combine(root,@"resources\app")))) throw new ArgumentException("unknown desktop layout");
        var allowed=new HashSet<string>(PrivateImages(client).Select(p=>Path.Combine(root,p)),StringComparer.OrdinalIgnoreCase);
        foreach (string p in paths.Skip(1)) {
            if (allowed.Contains(p)) continue;
            bool cached=client=="codex" && CachedCodexImage(local,p);
            if (client=="claude") {
                var caches=new[]{Path.Combine(roaming,@"Claude\claude-code"),
                    Path.Combine(local,@"Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude\claude-code")};
                cached=caches.Any(c=>Regex.IsMatch(p,"^"+Regex.Escape(c)+@"\\\d+(?:\.\d+){2}(?:[-+][\w.-]+)?\\[0-9a-f]{12,64}\\claude\.exe$",RegexOptions.IgnoreCase));
            }
            if (!cached) throw new ArgumentException("unknown private helper");
        }
        return paths.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x=>x,StringComparer.OrdinalIgnoreCase).ToArray();
    }

    // Store upgrades create the new process before the desktop can observe it.
    // Persist *deny-only* matches for the publisher + app-relative path ahead
    // of time. FWP_MATCH_PREFIX actually matches the END of a UTF-16 app ID.
    // Temporary permits always require a fully validated, exact image path.
    const string SuffixMark="@store:";
    static string[] BlockTargets(string client,string main,string[] paths) {
        if(!StoreRoot(client,Path.GetDirectoryName(main))) return paths;
        string tail=client=="claude" ? @"__pzs8sxrjxfjjc\app\" : @"__2p2nqsd0c76g0\app\";
        var entry=client=="claude" ? "claude.exe" : "chatgpt.exe";
        return paths.Concat(PrivateImages(client).Concat(new[]{entry}).Select(s=>SuffixMark+tail+s)).ToArray();
    }

    static bool SameInstall(string client,string current,string next) {
        if(String.Equals(current,next,StringComparison.OrdinalIgnoreCase)) return true;
        string a=Path.GetDirectoryName(current), b=Path.GetDirectoryName(next);
        if(StoreRoot(client,a) && StoreRoot(client,b))
            return String.Equals(Directory.GetParent(a).Parent.FullName,Directory.GetParent(b).Parent.FullName,
                                 StringComparison.OrdinalIgnoreCase);
        if(client!="claude") return false;
        string root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"AnthropicClaude");
        return new[]{a,b}.All(dir=>String.Equals(dir,root,StringComparison.OrdinalIgnoreCase) ||
            (String.Equals(Path.GetDirectoryName(dir),root,StringComparison.OrdinalIgnoreCase) &&
             Regex.IsMatch(Path.GetFileName(dir),@"^app-\d+(?:\.\d+){1,3}(?:[-+][\w.-]+)?$")));
    }

    const int PathBytes=128*1024;
    static string[] ReadUpdate(string client,string main,byte[] payload,out string next) {
        if(payload.Length==0 || payload.Length>PathBytes) throw new ArgumentException("update size");
        var paths=new UTF8Encoding(false,true).GetString(payload).Split('\n');
        next=paths[0];
        // The unprivileged writer can only renew this same lock. Check the
        // installed layout and every helper again on the elevated side.
        var validated=ValidPaths(client,paths);
        if(!SameInstall(client,main,next)) throw new ArgumentException("different install");
        string root=Path.GetDirectoryName(next);
        // The lower-privilege peer cannot omit an installed private helper
        // from the replacement policy, even if it sends a valid main path.
        foreach(string relative in PrivateImages(client)) {
            string image=Path.Combine(root,relative);
            if(File.Exists(image) && !validated.Contains(image,StringComparer.OrdinalIgnoreCase))
                throw new ArgumentException("missing private helper");
        }
        return validated;
    }

    sealed class Group : IDisposable {
        readonly IntPtr engine;
        // Windows cannot derive an app ID from an EXE that the updater
        // already removed. Keep validated IDs alive for this helper session
        // so a withdrawal and a recheck still work in that interval.
        readonly Dictionary<string,IntPtr> known=new Dictionary<string,IntPtr>(StringComparer.OrdinalIgnoreCase);
        readonly string id, label, sid;
        Guid provider, sublayer;
        readonly byte[] userDescriptor;
        internal bool Locked;
        int Slots { get { return Locked ? 2 : 5; } }
        Guid Layer(int slot) { return slot >= (Locked ? 1 : 2) ? V6 : V4; }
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
                Locked=text.StartsWith(LockedHeader,StringComparison.Ordinal);
                if (!Locked && !text.StartsWith(Header,StringComparison.Ordinal)) throw new InvalidDataException("unrecognized manifest");
                return text.Substring(Locked ? LockedHeader.Length : Header.Length).Split('\n');
            } finally { FwpmFreeMemory0(ref p); }
        }
        IntPtr GetId(string path) {
            if(path.StartsWith(SuffixMark,StringComparison.Ordinal)) return IntPtr.Zero;
            IntPtr p;
            if(!known.TryGetValue(path,out p)) {
                Ok(FwpmGetAppIdFromFileName0(path,out p),"image id");
                known.Add(path,p);
            }
            return p;
        }
        public void Dispose() {
            foreach(var image in known.Values) { var p=image; FwpmFreeMemory0(ref p); }
            known.Clear();
        }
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
        Condition[] Conditions(int slot,IntPtr appId,Arena a, int port=0) {
            var rules=new List<Condition> {
                new Condition{Field=App,Value=new Value{Type=12,Data=appId}},
                new Condition{Field=User,Value=new Value{Type=14,Data=a.Struct(a.Blob(userDescriptor))}}
            };
            if(!Locked) rules.Add(RemoteCondition(slot,a));
            else if(port>0) {
                rules.Add(new Condition{Field=Remote,Value=slot==0 ? new Value{Type=3,Data=new IntPtr(0x7f000001)} :
                    Address6(slot==1 ? "::1" : "::ffff:127.0.0.1",a)});
                rules.Add(new Condition{Field=Protocol,Value=new Value{Type=1,Data=new IntPtr(6)}});
                rules.Add(new Condition{Field=Port,Value=new Value{Type=2,Data=new IntPtr(port)}});
            }
            return rules.ToArray();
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
        Condition[] TargetConditions(string target,int slot,IntPtr appId,Arena a,int port=0) {
            var conditions=Conditions(slot,appId,a,port);
            if(target.StartsWith(SuffixMark,StringComparison.Ordinal)) {
                if(!Locked || port!=0) throw new InvalidDataException("invalid cross-version permission");
                string suffix=target.Substring(SuffixMark.Length).ToLowerInvariant();
                conditions[0].Match=11; // FWP_MATCH_PREFIX
                conditions[0].Value.Data=a.Struct(a.Blob(Encoding.Unicode.GetBytes(suffix+"\0")));
            }
            return conditions;
        }
        bool Matches(Filter filter,string target,int slot,IntPtr appId,Arena a) {
            if (filter.Provider==IntPtr.Zero || Read<Guid>(filter.Provider)!=provider || filter.Sublayer!=sublayer ||
                filter.Layer!=Layer(slot) || filter.Count!=(Locked ? 2 : 3) || filter.Action.Type!=Block ||
                (Locked && (filter.Weight.Type!=4 || filter.Weight.Data==IntPtr.Zero || Marshal.ReadInt64(filter.Weight.Data)!=1)) ||
                (filter.Flags & (Persistent|DisabledFilter))!=Persistent || filter.Conditions==IntPtr.Zero) return false;
            // BFE may sort the conditions by layer field index.
            foreach(var need in TargetConditions(target,slot,appId,a)) {
                bool found=false;
                for (int i=0;i<filter.Count;i++) {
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
                for(int i=0;i<Slots;i++) {
                    var key=FilterKey(path,i); IntPtr p;
                    uint status=FwpmFilterGetByKey0(engine,ref key,out p);
                    if(status==MissingFilter) return false;
                    Ok(status,"filter read");
                    try { using(var a=new Arena()) if(!Matches(Read<Filter>(p),path,i,appId,a)) return false; }
                    finally { FwpmFreeMemory0(ref p); }
                }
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
        void Add(IntPtr handle,Guid key,string path,int slot,IntPtr appId,IntPtr rights,int port) {
            using(var a=new Arena()) {
                var rules=TargetConditions(path,slot,appId,a,port);
                int size=Marshal.SizeOf(typeof(Condition)); var ptr=a.Alloc(rules.Length*size);
                for(int i=0;i<rules.Length;i++) Marshal.StructureToPtr(rules[i],IntPtr.Add(ptr,i*size),false);
                var filter=new Filter{Key=key,Display=new Display{Name=a.Text("Anti.Wall / "+Path.GetFileName(path))},
                    Flags=port==0 ? Persistent : 0,Provider=a.Struct(provider),Layer=Layer(slot),Sublayer=sublayer,
                    Count=(uint)rules.Length,Conditions=ptr,Action=new Action{Type=port==0 ? Block : Permit}};
                // Explicit weights within our own sublayer. Other Windows policies still apply.
                if(Locked) filter.Weight=new Value{Type=4,Data=a.Struct(port==0 ? 1UL : 2UL)};
                ulong filterId; Ok(FwpmFilterAdd0(handle,ref filter,rights,out filterId),"filter add "+slot);
            }
        }
        public void Install(string[] paths) {
            using(var a=new Arena()) {
                var display=new Display{Name=a.Text(label)};
                var prov=new Provider{Key=provider,Display=display,Flags=Persistent,
                    Data=a.Blob(StrictUtf8.GetBytes((Locked ? LockedHeader : Header)+String.Join("\n",paths)))};
                var access=new RawSecurityDescriptor("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;"+sid+")");
                var rights=new byte[access.BinaryLength]; access.GetBinaryForm(rights,0);
                IntPtr policyAccess=a.Bytes(rights);
                Ok(FwpmProviderAdd0(engine,ref prov,policyAccess),"provider add");
                var layer=new Sublayer{Key=sublayer,Provider=a.Struct(provider),Display=display,Flags=1,Weight=0x7000};
                Ok(FwpmSubLayerAdd0(engine,ref layer,policyAccess),"sublayer add");
                foreach(var path in paths) {
                    IntPtr appId=GetId(path);
                    for (int slot=0;slot<Slots;slot++) Add(engine,FilterKey(path,slot),path,slot,appId,policyAccess,0);
                }
            }
        }
        public void Configure(string[] wanted,bool remove,bool locked) {
            Ok(FwpmTransactionBegin0(engine,0),"begin");
            bool committed=false;
            try {
                var current=Manifest();
                if(!remove && current!=null && Locked==locked &&
                   current.SequenceEqual(wanted,StringComparer.OrdinalIgnoreCase) && Verified(wanted)) return;
                if(current!=null) Remove(current);
                if(!remove) {
                    Locked=locked;
                    Install(wanted);
                    if(!Verified(wanted)) throw new InvalidDataException("filter verification");
                }
                Ok(FwpmTransactionCommit0(engine),"commit");
                committed=true;
            } finally { if(!committed) FwpmTransactionAbort0(engine); }
        }

        // Persistent rules deny even loopback. Only this second, dynamic WFP
        // session can temporarily open the checked TCP endpoints in our layer.
        void Refresh(IntPtr handle, Dictionary<string,IntPtr> images, List<Guid> keys, int[] v4,int[] v6) {
            Ok(FwpmTransactionBegin0(handle,0),"listener begin");
            try {
                for(int i=0;i<keys.Count;i++) {
                    var key=keys[i];
                    Ok(FwpmFilterDeleteByKey0(handle,ref key),"listener remove");
                }
                keys.Clear();
                foreach(var image in images) for(int slot=0;slot<3;slot++) {
                    foreach(int port in slot==1 ? v6 : v4) {
                        var key=Guid.NewGuid();
                        Add(handle,key,image.Key,slot,image.Value,IntPtr.Zero,port);
                        keys.Add(key);
                    }
                }
                Ok(FwpmTransactionCommit0(handle),"listener commit");
            } catch { FwpmTransactionAbort0(handle); throw; }
        }
        string[] Capture(string client,string main,string[] paths,Dictionary<string,IntPtr> images) {
            // Old images stay on the deny list while a version is replaced.
            // Only the newly validated set can receive an endpoint exception.
            images.Clear();
            foreach(string path in paths) images.Add(path,GetId(path));
            return BlockTargets(client,main,known.Keys.OrderBy(p=>p,StringComparer.OrdinalIgnoreCase).ToArray());
        }
        // An independent, dynamic deny-only sublayer. No provider, filter or
        // permit from the persistent guard is created, removed or replaced.
        // Keep private, shared, link-local, loopback and multicast ranges out
        // of this policy. IPv4-mapped peers get the same exclusions on V6.
        static IEnumerable<Range> NetworkRanges(bool ipv6,Arena a) {
            uint[,] spans={
                {0x01000000,0x09ffffff}, {0x0b000000,0x643fffff},
                {0x64800000,0x7effffff}, {0x80000000,0xa9fdffff},
                {0xa9ff0000,0xac0fffff}, {0xac200000,0xc0a7ffff},
                {0xc0a90000,0xdfffffff}
            };
            foreach(string prefix in ipv6 ? new[]{"::ffff:", "64:ff9b::"} : new[]{""}) {
                Func<uint,Value> addr=n=>ipv6
                    ? Address6(prefix+(n>>16).ToString("x")+":"+(n&65535).ToString("x"),a)
                    : new Value{Type=3,Data=new IntPtr((long)n)};
                for(int i=0;i<spans.GetLength(0);i++)
                    yield return new Range{Low=addr(spans[i,0]),High=addr(spans[i,1])};
            }
            if(ipv6)
                yield return new Range{Low=Address6("2000::",a),High=Address6("3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",a)};
        }
        IEnumerable<Condition[]> NetworkConditions(string path,int slot,IntPtr appId,Arena a) {
            // The first two conditions are always the verified image and SID.
            if(appId==IntPtr.Zero || path.StartsWith(SuffixMark,StringComparison.Ordinal))
                throw new InvalidOperationException("network image");
            var image=Conditions(slot,appId,a);
            if(!Locked || image.Length!=2) throw new InvalidOperationException("network scope");
            foreach(var span in NetworkRanges(slot==1,a)) {
                var remote=new Condition{Field=Remote,Match=5,Value=new Value{Type=258,Data=a.Struct(span)}};
                foreach(int port in new[]{0,53,853}) {
                    var conditions=new List<Condition>(image);
                    conditions.Add(remote);
                    conditions.Add(new Condition{Field=Protocol,Value=new Value{Type=1,Data=new IntPtr(port==0 ? 17 : 6)}});
                    if(port!=0) conditions.Add(new Condition{Field=Port,Value=new Value{Type=2,Data=new IntPtr(port)}});
                    yield return conditions.ToArray();
                }
            }
        }
        void ProtectNetwork(IntPtr handle,Guid layer,string[] paths,HashSet<string> covered) {
            Ok(FwpmTransactionBegin0(handle,0),"network begin");
            try {
                using(var a=new Arena()) {
                    if(covered.Count==0) {
                        var entry=new Sublayer{Key=layer,Display=new Display{Name=a.Text(label+" / DNS + UDP")},Weight=0x7000};
                        Ok(FwpmSubLayerAdd0(handle,ref entry,IntPtr.Zero),"network sublayer");
                    }
                }
                int size=Marshal.SizeOf(typeof(Condition));
                foreach(var path in paths) {
                    if(!covered.Add(path)) continue;
                    if(covered.Count>512) throw new InvalidDataException("too many network targets");
                    using(var a=new Arena()) {
                        var display=new Display{Name=a.Text("Anti.Wall / DNS + UDP / "+Path.GetFileName(path))};
                        var conditions=a.Alloc(size*5);
                        for(int slot=0;slot<2;slot++)
                            foreach(var rules in NetworkConditions(path,slot,GetId(path),a)) {
                                for(int i=0;i<rules.Length;i++)
                                    Marshal.StructureToPtr(rules[i],IntPtr.Add(conditions,i*size),false);
                                var filter=new Filter{Key=Guid.NewGuid(),Display=display,Layer=Layer(slot),Sublayer=layer,
                                    Count=(uint)rules.Length,Conditions=conditions,Action=new Action{Type=Block}};
                                ulong installed;
                                Ok(FwpmFilterAdd0(handle,ref filter,IntPtr.Zero,out installed),"network block");
                            }
                    }
                }
                Ok(FwpmTransactionCommit0(handle),"network commit");
            } catch { FwpmTransactionAbort0(handle); throw; }
        }
        public void Monitor(string client,string main,string[] paths,string descriptor,bool networkOnly) {
            if(!Regex.IsMatch(descriptor,@"^[1-9]\d{0,9}-[1-9]\d{0,18}-[0-9a-f]{32}\z"))
                throw new ArgumentException("lock owner");
            string[] owner=descriptor.Split('-');
            int reserved=client=="antigravity" ? 17897 : client=="claude" ? 17898 : 17899;
            using(var parent=Process.GetProcessById(Int32.Parse(owner[0])))
            using(var self=Process.GetCurrentProcess())
            using(var map=MemoryMappedFile.OpenExisting(@"Local\AntiWall-"+descriptor,MemoryMappedFileRights.ReadWrite))
            using(var view=map.CreateViewAccessor(0,32+PathBytes,MemoryMappedFileAccess.ReadWrite))
            using(var arena=new Arena()) {
                int session=parent.SessionId;
                if(session!=self.SessionId || parent.StartTime.ToFileTimeUtc()!=Int64.Parse(owner[1]) ||
                   parent.HasExited || view.ReadInt32(0)<1) return;
                var images=new Dictionary<string,IntPtr>();
                var keys=new List<Guid>();
                IntPtr handle=IntPtr.Zero;
                try {
                    string[] blocks=null;
                    if(networkOnly) Locked=true; // Exact validated paths only, no store suffix match or permits.
                    else {
                        blocks=Capture(client,main,paths,images);
                        Configure(blocks,false,true);
                    }
                    IntPtr info=arena.Struct(new Session{Flags=1,Timeout=3000});
                    Ok(FwpmEngineOpen0(IntPtr.Zero,10,IntPtr.Zero,info,out handle),"listener session");
                    var covered=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    var networkLayer=Guid.NewGuid();
                    if(networkOnly) ProtectNetwork(handle,networkLayer,paths,covered);
                    int[] previous4=new int[0],previous6=new int[0];
                    int acknowledged=0, fastChecks=0;
                    do {
                        int ticket=view.ReadInt32(0);
                        if(ticket<0) break;
                        int pid=view.ReadInt32(8); long created=view.ReadInt64(16);
                        int length=view.ReadInt32(28);
                        if(ticket==0 || ticket!=view.ReadInt32(0)) continue;
                        if(ticket!=acknowledged && length!=0) {
                            if(length<0 || length>PathBytes) throw new ArgumentException("update length");
                            byte[] bytes=new byte[length];
                            if(view.ReadArray(32,bytes,0,length)!=length) throw new EndOfStreamException();
                            if(ticket!=view.ReadInt32(0)) continue;
                            string next;
                            var wanted=ReadUpdate(client,main,bytes,out next);
                            // Dynamic permits reference the old sublayer. Withdraw
                            // them first. Configure swaps persistent denies in a
                            // single WFP transaction; failure retains the old set.
                            previous4=previous6=new int[0];
                            if(keys.Count>0) Refresh(handle,images,keys,previous4,previous6);
                            if(networkOnly) ProtectNetwork(handle,networkLayer,wanted,covered);
                            else {
                                blocks=Capture(client,next,wanted,images);
                                Configure(blocks,false,true);
                            }
                            paths=wanted; main=next;
                            if(ticket!=view.ReadInt32(0)) continue;
                        }
                        if(networkOnly) {
                            if(pid!=0 || created!=0) throw new InvalidDataException("network mode has no port grants");
                            acknowledged=ticket;
                            view.Write(24,Environment.TickCount);
                            view.Write(4,ticket);
                            continue;
                        }
                        if(fastChecks>0) fastChecks--;
                        int[] v4,v6;
                        AntiWallListeners.Find(paths,sid,session,reserved,pid,created,out v4,out v6);
                        if(!previous4.SequenceEqual(v4) || !previous6.SequenceEqual(v6)) {
                            Refresh(handle,images,keys,v4,v6);
                            previous4=v4; previous6=v6;
                            fastChecks=100;
                        }
                        if(ticket!=acknowledged) {
                            if(!Verified(blocks)) throw new InvalidDataException("lock verification");
                            acknowledged=ticket;
                            fastChecks=300;
                        }
                        view.Write(24,Environment.TickCount);
                        view.Write(4,pid==0 || v4.Contains(reserved) ? ticket : 0);
                    } while(!parent.WaitForExit(fastChecks>0 ? 15 : 100));
                } finally {
                    if(handle!=IntPtr.Zero) FwpmEngineClose0(handle);
                    view.Write(4,0);
                }
            }
        }
    }

    public static int Main(string[] args) {
        try {
            if(args.Length<3 || !new[]{"set","check","remove","lock","network"}.Contains(args[0]) ||
                !new[]{"antigravity","claude","codex"}.Contains(args[1]) || !Environment.Is64BitProcess)
                throw new ArgumentException("operation/client/architecture");
            string op=args[0],client=args[1],sid=args[2];
            using(var identity=WindowsIdentity.GetCurrent())
                if(identity.User==null || identity.User.Value!=sid) throw new ArgumentException("different Windows user");
            bool monitor=op=="lock" || op=="network";
            string[] wanted=args.Skip(monitor?4:3).ToArray();
            if(op=="set" || monitor || wanted.Length>0) wanted=ValidPaths(client,wanted);
            if(op=="remove" && wanted.Length!=0) throw new ArgumentException("remove takes no image list");
            IntPtr engine; Ok(FwpmEngineOpen0(IntPtr.Zero,10,IntPtr.Zero,IntPtr.Zero,out engine),"engine open");
            try {
                using(var group=new Group(engine,client,sid)) {
                    if(op=="check") {
                        // An ordinary Windows user can read our objects but cannot start an
                        // engine-wide read transaction. DACLs grant the owner read-only access.
                        var manifest=group.Manifest();
                        if(manifest==null) return 3;
                        if(wanted.Length==0) return 0;
                        if(group.Locked || !manifest.SequenceEqual(wanted,StringComparer.OrdinalIgnoreCase) || !group.Verified(wanted)) return 3;
                        var after=group.Manifest();
                        return after!=null && !group.Locked && manifest.SequenceEqual(after,StringComparer.OrdinalIgnoreCase)?0:3;
                    }
                    if(monitor) group.Monitor(client,args[4],wanted,args[3],op=="network");
                    else group.Configure(wanted,op=="remove",false);
                    return 0;
                }
            } finally { FwpmEngineClose0(engine); }
        } catch(WfpError e) {
            Console.Error.WriteLine(e.Message); return e.Code==5 || e.Code==0x80070005 ? 5:4;
        } catch(Exception e) {
            Console.Error.WriteLine(e.GetType().Name+": "+e.Message); return 4;
        }
    }
}
