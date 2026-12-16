using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

// Management entry point for the explicitly elevated installer only. The live
// service never installs files, accepts an executable path or calls Manage.
internal static class ServiceSetup
{
    internal const string Name = "AntiWallTunService";
    const string Display = "Anti.Wall TUN Service";
    const string Marker = "Anti.Wall.TUN/b0aa1419-9559-4b59-bccd-b46e92f6f92e";
    const string Server = "AntiWallService.exe", Worker = "AntiWall.TunWorker.exe";
    const string Admins = "S-1-5-32-544", SystemSid = "S-1-5-18";
    const string InstallerSid = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    const string Engine = @"core\mihomo.exe", Geo = @"core\geosite.dat", Country = @"core\Country.mmdb";
    static readonly string[] Files = { Server, Worker, "owner.sid", Engine, Geo, Country };

    internal static string Root {
        get {
            string folder = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            if (folder.Length < 4 || folder[1] != ':' || folder[2] != '\\')
                throw new IOException("Program Files is unavailable.");
            return Path.Combine(folder, "AntiWall.TunService");
        }
    }

    static string Image { get { return "\"" + Path.Combine(Root, Server) + "\""; } }
    static bool Exists(string path) {
        try { File.GetAttributes(path); return true; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    static bool Trusted(string sid) {
        return sid == SystemSid || sid == Admins || sid == InstallerSid;
    }

    static bool Protected(string path, bool folder, bool privateRuntime = false) {
        FileAttributes attr = File.GetAttributes(path);
        if ((attr & FileAttributes.ReparsePoint) != 0 || ((attr & FileAttributes.Directory) != 0) != folder)
            return false;
        FileSystemSecurity acl = folder ? (FileSystemSecurity)Directory.GetAccessControl(path)
                                        : File.GetAccessControl(path);
        if (!Trusted(acl.GetOwner(typeof(SecurityIdentifier)).Value)) return false;
        var sd = new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(), 0);
        if (sd.DiscretionaryAcl == null) return false;
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier))) {
            if (rule.AccessControlType != AccessControlType.Allow ||
                (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0 ||
                Trusted(rule.IdentityReference.Value)) continue;
            // Generic read/execute bits and the corresponding expanded rights.
            if (privateRuntime || ((uint)rule.FileSystemRights & ~0xa01200a9u) != 0) return false;
        }
        return true;
    }

    static bool ValidTree(string directory, bool complete) {
        if (!Protected(directory, true)) return false;
        string marker = Path.Combine(directory, "install.id");
        if (!Protected(marker, false) || new FileInfo(marker).Length != Marker.Length ||
            File.ReadAllText(marker, Encoding.ASCII) != Marker) return false;
        foreach (string part in new [] { "core", "runtime" }) {
            string dir = Path.Combine(directory, part);
            if (Exists(dir) ? !Protected(dir, true, part == "runtime") : complete) return false;
        }
        foreach (string file in Files) {
            string path = Path.Combine(directory, file);
            if (Exists(path) ? !Protected(path, false) : complete) return false;
        }
        return true;
    }

    internal static bool ValidInstall() {
        try { return Protected(Path.GetDirectoryName(Root), true) && ValidTree(Root, true); }
        catch { return false; }
    }

    // Explicit owner and protected DACL: do not leave ownership with the
    // installer's unelevated user, even on machines with custom inheritance.
    static void MakeFolder(string path, bool privateRuntime = false) {
        var acl = new DirectorySecurity();
        acl.SetSecurityDescriptorSddlForm("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" +
                                         (privateRuntime ? "" : "(A;OICI;0x1200a9;;;BU)"));
        if (Exists(path)) throw new IOException("Directory exists.");
        Directory.CreateDirectory(path, acl);
        if (!Protected(path, true, privateRuntime)) throw new IOException("Unsafe directory.");
    }

    static FileStream NewFile(string target) {
        var acl = new FileSecurity();
        acl.SetSecurityDescriptorSddlForm("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)");
        return new FileStream(target, FileMode.CreateNew, FileSystemRights.Write, FileShare.None,
                              65536, FileOptions.SequentialScan, acl);
    }

    static string Hash(Stream source) {
        using (var sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(source)).Replace("-", "").ToLowerInvariant();
    }

    static void CopyVerified(Stream source, string target, string digest) {
        if (source == null) throw new InvalidDataException();
        using (var output = NewFile(target)) source.CopyTo(output);
        using (var copy = File.OpenRead(target))
            if (Hash(copy) != digest) throw new InvalidDataException();
    }

    static void WriteAscii(string target, string value) {
        byte[] bytes = Encoding.ASCII.GetBytes(value);
        using (var file = NewFile(target)) file.Write(bytes, 0, bytes.Length);
    }

    static bool LocalSource(string path) {
        if (String.IsNullOrEmpty(path) || path.Length < 4 || path[1] != ':' || path[2] != '\\' ||
            path.IndexOf(':', 2) >= 0 || path != Path.GetFullPath(path) ||
            new DriveInfo(path.Substring(0, 3)).DriveType != DriveType.Fixed) return false;
        for (var folder = new DirectoryInfo(Path.GetDirectoryName(path)); folder != null; folder = folder.Parent)
            if ((folder.Attributes & FileAttributes.ReparsePoint) != 0) return false;
        return (File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == 0;
    }

    static void StageCore(string stage, string sourceExe, string relative, string digest) {
        string path = Path.Combine(Path.GetDirectoryName(sourceExe), relative);
        if (!LocalSource(path)) throw new InvalidDataException();
        using (var input = File.OpenRead(path)) {
            // Verify before publishing any bytes into a readable directory.
            if (Hash(input) != digest) throw new InvalidDataException();
            input.Position = 0;
            CopyVerified(input, Path.Combine(stage, relative), digest);
        }
    }

    static void Stage(string stage, string sourceExe, string ownerSid) {
        WriteAscii(Path.Combine(stage, "install.id"), Marker);
        MakeFolder(Path.Combine(stage, "core"));
        MakeFolder(Path.Combine(stage, "runtime"), true);
        WriteAscii(Path.Combine(stage, "owner.sid"), ownerSid);
        var assembly = Assembly.GetExecutingAssembly();
        using (var self = File.OpenRead(assembly.Location)) {
            string digest = Hash(self);
            self.Position = 0;
            CopyVerified(self, Path.Combine(stage, Server), digest);
        }
        using (var worker = assembly.GetManifestResourceStream("AntiWallWorker"))
            CopyVerified(worker, Path.Combine(stage, Worker), ServiceBuild.WorkerHash);
        // The worker is embedded. The user-supplied path is only the location
        // of the three version-pinned engine files, never a service image.
        StageCore(stage, sourceExe, Engine, ServiceBuild.CoreHash);
        StageCore(stage, sourceExe, Geo, ServiceBuild.GeoHash);
        StageCore(stage, sourceExe, Country, ServiceBuild.CountryHash);
        if (!ValidTree(stage, true)) throw new InvalidDataException();
    }

    // The caller has either just created this directory or verified its
    // ownership marker. Never recurse into runtime or remove unknown files.
    static bool RemoveKnown(string directory) {
        try {
            if (!Protected(directory, true)) return false;
            foreach (string sub in new [] { "runtime", "core" }) {
                string path = Path.Combine(directory, sub);
                if (Exists(path) && !Protected(path, true)) return false;
            }
            foreach (string file in Files) {
                string path = Path.Combine(directory, file);
                if (Exists(path) && Protected(path, false)) File.Delete(path);
            }
            foreach (string sub in new [] { "runtime", "core" }) {
                string path = Path.Combine(directory, sub);
                if (Exists(path)) Directory.Delete(path, false);
            }
            string marker = Path.Combine(directory, "install.id");
            foreach (string entry in Directory.GetFileSystemEntries(directory))
                if (!String.Equals(entry, marker, StringComparison.OrdinalIgnoreCase)) return false;
            File.Delete(marker);
            Directory.Delete(directory, false);
            return true;
        } catch { return false; }
    }

    const string Dll = "advapi32.dll";
    const uint Access = 0x10000 | 0x20 | 0x10 | 0x4 | 0x2 | 0x1;
    const uint Stopped = 1, Starting = 2, Stopping = 3, Running = 4, Auto = 2;
    sealed class Handle : SafeHandleZeroOrMinusOneIsInvalid {
        public Handle() : base(true) { }
        protected override bool ReleaseHandle() { return CloseServiceHandle(handle); }
    }
    [StructLayout(LayoutKind.Sequential)] struct Config {
        public uint Type, Start, Error;
        public IntPtr Path, Group;
        public uint Tag;
        public IntPtr Dependencies, Account, DisplayName;
    }
    [StructLayout(LayoutKind.Sequential)] struct State {
        public uint Type, Status, Controls, Code, Specific, Checkpoint, Hint;
    }
    [DllImport(Dll, SetLastError=true)] static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport(Dll, CharSet=CharSet.Unicode, SetLastError=true)]
    static extern Handle OpenSCManager(string host, string database, uint access);
    [DllImport(Dll, CharSet=CharSet.Unicode, SetLastError=true)]
    static extern Handle OpenService(Handle manager, string name, uint access);
    [DllImport(Dll, CharSet=CharSet.Unicode, SetLastError=true)]
    static extern Handle CreateService(Handle manager, string name, string display, uint access, uint type,
        uint start, uint error, string path, string group, IntPtr tag, string deps, string user, string password);
    [DllImport(Dll, CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool QueryServiceConfig(Handle service, IntPtr data, int length, out int required);
    [DllImport(Dll, CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool ChangeServiceConfig(Handle service, uint type, uint start, uint error, string path,
        string group, IntPtr tag, string deps, string user, string password, string display);
    [DllImport(Dll, SetLastError=true)] static extern bool QueryServiceStatus(Handle service, out State state);
    [DllImport(Dll, SetLastError=true)] static extern bool ControlService(Handle service, uint control, out State state);
    [DllImport(Dll, CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool StartService(Handle service, int count, IntPtr args);
    [DllImport(Dll, SetLastError=true)] static extern bool DeleteService(Handle service);

    static bool Registered(Handle service, out uint mode) {
        mode = Auto;
        IntPtr buffer = Marshal.AllocHGlobal(8192);
        try {
            int size;
            if (!QueryServiceConfig(service, buffer, 8192, out size)) return false;
            var config = (Config)Marshal.PtrToStructure(buffer, typeof(Config));
            mode = config.Start;
            return config.Type == 0x10 && Marshal.PtrToStringUni(config.DisplayName) == Display &&
                String.Equals(Marshal.PtrToStringUni(config.Path), Image, StringComparison.OrdinalIgnoreCase) &&
                String.Equals(Marshal.PtrToStringUni(config.Account), "LocalSystem", StringComparison.OrdinalIgnoreCase);
        } finally { Marshal.FreeHGlobal(buffer); }
    }

    static bool SetMode(Handle service, uint mode) {
        return ChangeServiceConfig(service, uint.MaxValue, mode, uint.MaxValue, null, null,
                                   IntPtr.Zero, null, null, null, null);
    }

    static bool Transition(Handle service, uint desired) {
        var watch = Stopwatch.StartNew();
        bool sent = false;
        while (watch.ElapsedMilliseconds < 15000) {
            State state;
            if (!QueryServiceStatus(service, out state)) return false;
            if (state.Status == desired) return true;
            if (state.Status != Starting && state.Status != Stopping) {
                if (desired == Running) {
                    if (sent || !StartService(service, 0, IntPtr.Zero)) return false;
                } else if (!sent && !ControlService(service, 1, out state) && Marshal.GetLastWin32Error() != 1062)
                    return false;
                sent = true;
            }
            Thread.Sleep(150);
        }
        return false;
    }

    static void MoveStopped(string target) {
        // SCM can report STOPPED just before the last image handle is released.
        for (int attempt = 0; ; ++attempt) {
            try { Directory.Move(Root, target); return; }
            catch (IOException) { if (attempt >= 15) throw; }
            catch (UnauthorizedAccessException) { if (attempt >= 15) throw; }
            Thread.Sleep(120);
        }
    }

    // Keep the old installation intact until Windows reports SERVICE_RUNNING.
    // Staging on the same volume allows directory moves without partial copies.
    static int Swap(Handle manager, Handle previous, uint mode, bool restart, string stage, bool existed) {
        string backup = Root + ".previous-" + Guid.NewGuid().ToString("N");
        Handle service = previous;
        bool moved = false, installed = false, created = false, changed = false;
        int failure = 17;
        try {
            if (existed) { MoveStopped(backup); moved = true; }
            Directory.Move(stage, Root);
            installed = true;
            failure = 14;
            if (previous.IsInvalid) {
                service = CreateService(manager, Name, Display, Access, 0x10, Auto, 1, Image,
                                        null, IntPtr.Zero, null, null, null);
                if (service.IsInvalid) throw new IOException();
                created = true;
            } else if (mode != Auto) {
                if (!SetMode(service, Auto)) throw new IOException();
                changed = true;
            }
            failure = 16;
            if (!Transition(service, Running)) throw new IOException();
            return moved && !RemoveKnown(backup) ? 19 : 0;
        } catch {
            try {
                if (!service.IsInvalid && !Transition(service, Stopped)) return 18;
                if (created && !DeleteService(service)) return 18;
                if (changed && !SetMode(service, mode)) return 18;
                if (installed) MoveStopped(stage);
                if (moved) Directory.Move(backup, Root);
                if (restart && !Transition(previous, Running)) return 18;
                return failure;
            } catch { return 18; }
        } finally { if (service != previous) service.Dispose(); }
    }

    static int Execute(string action, string sourceExe, string ownerSid) {
        bool uninstall = action == "uninstall";
        if (!Protected(Path.GetDirectoryName(Root), true)) return 12;
        bool existed = Exists(Root);
        if (existed && !ValidTree(Root, false)) return 12;
        using (var manager = OpenSCManager(null, null, uninstall ? 1u : 3u)) {
            if (manager.IsInvalid) return 14;
            using (var previous = OpenService(manager, Name, Access)) {
                uint mode = Auto;
                if (previous.IsInvalid) {
                    if (Marshal.GetLastWin32Error() != 1060) return 14;
                } else if (!Registered(previous, out mode)) return 12;
                if (action == "install" && (existed || !previous.IsInvalid)) return 12;
                string stage = Root + ".new-" + Guid.NewGuid().ToString("N");
                bool staged = false;
                try {
                    if (!uninstall) {
                        MakeFolder(stage);
                        staged = true;
                        try { Stage(stage, sourceExe, ownerSid); } catch { return 13; }
                    }
                    bool restart = false;
                    if (!previous.IsInvalid) {
                        State initial;
                        if (!QueryServiceStatus(previous, out initial)) return 14;
                        restart = initial.Status == Running || initial.Status == Starting;
                        if (!Transition(previous, Stopped)) return 15;
                    }
                    if (!uninstall) return Swap(manager, previous, mode, restart, stage, existed);
                    string removed = Root + ".uninstalled-" + Guid.NewGuid().ToString("N");
                    if (existed) {
                        try { MoveStopped(removed); }
                        catch {
                            if (restart && !Transition(previous, Running)) return 18;
                            return 17;
                        }
                    }
                    if (!previous.IsInvalid && !DeleteService(previous)) {
                        if (existed) Directory.Move(removed, Root);
                        if (restart && !Transition(previous, Running)) return 18;
                        return 14;
                    }
                    return existed && !RemoveKnown(removed) ? 19 : 0;
                } finally { if (staged && Exists(stage)) RemoveKnown(stage); }
            }
        }
    }

    internal static int Manage(string action, string sourceExe, string ownerSid) {
        try {
            using (var identity = WindowsIdentity.GetCurrent())
                if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) return 10;
            if (action != "install" && action != "repair" && action != "uninstall") return 11;
            try {
                if (new SecurityIdentifier(ownerSid).Value != ownerSid || !LocalSource(sourceExe)) return 11;
            } catch { return 11; }
            using (var gate = new Mutex(false, @"Global\AntiWallTunService.Setup.b0aa1419")) {
                try { if (!gate.WaitOne(0)) return 20; } catch (AbandonedMutexException) { }
                try { return Execute(action, sourceExe, ownerSid); }
                finally { gate.ReleaseMutex(); }
            }
        } catch { return 17; }
    }
}
