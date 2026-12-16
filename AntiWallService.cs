// Windows service for one authenticated Anti.Wall TUN session at a time.
// No command lines, executable paths or system settings come from the pipe.
using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

[assembly: AssemblyTitle("Anti.Wall TUN Service")]
[assembly: AssemblyFileVersion(ServiceBuild.Version + ".0")]
[assembly: AssemblyVersion(ServiceBuild.Version + ".0")]

internal sealed class AntiWallService : ServiceBase
{
    internal const string PipeName = "AntiWall.TunService.v1";
    private readonly ManualResetEvent stopping = new ManualResetEvent(false);
    private Thread thread;
    private SecurityIdentifier owner;
    private Process worker;
    private IntPtr job;
    private SafeFileHandle gui;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out int pid);
    [DllImport("kernel32.dll")]
    private static extern bool CancelIoEx(SafePipeHandle pipe, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeFileHandle OpenProcess(uint access, bool inherit, int pid);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(SafeFileHandle process, uint access, out SafeFileHandle token);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageName(SafeFileHandle process, int flags, StringBuilder path, ref int count);
    [DllImport("kernel32.dll")]
    private static extern uint WaitForSingleObject(SafeFileHandle handle, uint timeout);
    [DllImport("kernel32.dll")]
    private static extern IntPtr CreateJobObject(IntPtr attributes, IntPtr name);
    [DllImport("kernel32.dll")]
    private static extern bool SetInformationJobObject(IntPtr job, int kind, byte[] info, int size);
    [DllImport("kernel32.dll")]
    private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    private static SecurityIdentifier User(SafeFileHandle process)
    {
        SafeFileHandle token;
        if (process.IsInvalid || !OpenProcessToken(process, 8, out token))
            throw new UnauthorizedAccessException();
        using (token)
        using (WindowsIdentity id = new WindowsIdentity(token.DangerousGetHandle()))
            return id.User;
    }

    private static string Image(SafeFileHandle process)
    {
        int size = 32768;
        StringBuilder path = new StringBuilder(size);
        if (!QueryFullProcessImageName(process, 0, path, ref size))
            throw new UnauthorizedAccessException();
        return path.ToString();
    }

    private static int Main(string[] args)
    {
        if (args.Length == 0)
        {
            ServiceBase.Run(new AntiWallService());
            return 0;
        }
        int pid;
        if (args.Length != 2 || !Int32.TryParse(args[1], out pid) || pid <= 0 ||
            (args[0] != "install" && args[0] != "repair" && args[0] != "uninstall"))
            return 11;
        // UAC can run under different credentials. Grant only the requesting
        // desktop account access to the service, never the entire Users group.
        try
        {
            using (SafeFileHandle client = OpenProcess(0x1000, false, pid))
                return ServiceSetup.Manage(args[0], Image(client), User(client).Value);
        }
        catch { return 11; }
    }

    internal AntiWallService()
    {
        ServiceName = ServiceSetup.Name;
        CanShutdown = true;
        AutoLog = false;
    }

    private static string At(string relative) { return Path.Combine(ServiceSetup.Root, relative); }

    private static void CheckFile(string relative, string expected)
    {
        using (FileStream input = File.Open(At(relative), FileMode.Open, FileAccess.Read, FileShare.Read))
        using (SHA256 hash = SHA256.Create())
        {
            string actual = BitConverter.ToString(hash.ComputeHash(input)).Replace("-", "").ToLowerInvariant();
            if (actual != expected) throw new InvalidDataException();
        }
    }

    protected override void OnStart(string[] args)
    {
        if (!WindowsIdentity.GetCurrent().IsSystem || !ServiceSetup.ValidInstall() ||
            !String.Equals(Assembly.GetExecutingAssembly().Location, At("AntiWallService.exe"),
                           StringComparison.OrdinalIgnoreCase)) throw new UnauthorizedAccessException();
        CheckFile("AntiWall.TunWorker.exe", ServiceBuild.WorkerHash);
        CheckFile(@"core\mihomo.exe", ServiceBuild.CoreHash);
        CheckFile(@"core\geosite.dat", ServiceBuild.GeoHash);
        CheckFile(@"core\Country.mmdb", ServiceBuild.CountryHash);
        owner = new SecurityIdentifier(File.ReadAllText(At("owner.sid")).Trim());
        NamedPipeServerStream pipe = CreatePipe(owner);
        thread = new Thread(() => Serve(pipe)) { IsBackground = true };
        thread.Start();
    }

    protected override void OnStop()
    {
        stopping.Set();
        if (thread != null) thread.Join(11000);
    }

    protected override void OnShutdown() { OnStop(); }

    internal static NamedPipeServerStream CreatePipe(SecurityIdentifier sid)
    {
        var acl = new PipeSecurity();
        acl.SetAccessRuleProtection(true, false);
        acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                                            PipeAccessRights.FullControl, AccessControlType.Deny));
        acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                                            PipeAccessRights.FullControl, AccessControlType.Allow));
        acl.AddAccessRule(new PipeAccessRule(sid, PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize,
                                            AccessControlType.Allow));
        return new NamedPipeServerStream(PipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
                                        PipeOptions.Asynchronous, 256, 256, acl);
    }

    private void Serve(NamedPipeServerStream pipe)
    {
        using (pipe)
        try
        {
            while (!stopping.WaitOne(0))
            {
                IAsyncResult connect = pipe.BeginWaitForConnection(null, null);
                using (WaitHandle wait = connect.AsyncWaitHandle)
                {
                    while (!wait.WaitOne(250))
                    {
                        if (stopping.WaitOne(0))
                        {
                            CancelIoEx(pipe.SafePipeHandle, IntPtr.Zero);
                            try { pipe.EndWaitForConnection(connect); } catch (IOException) { }
                            return;
                        }
                        Reap();
                    }
                    pipe.EndWaitForConnection(connect);
                }
                try
                {
                    byte result;
                    try { result = Request(pipe); }
                    catch { result = 4; }
                    pipe.WriteByte(result);
                    // Let the client consume the reply before disconnecting.
                    byte[] ack = new byte[1];
                    Read(pipe, ack);
                }
                catch (IOException) { }
                finally { pipe.Disconnect(); }
            }
        }
        catch (Exception)
        {
            if (!stopping.WaitOne(0)) { ExitCode = 1064; ThreadPool.QueueUserWorkItem(_ => Stop()); }
        }
        finally { Finish(true); }
    }

    private static bool Read(NamedPipeServerStream pipe, byte[] bytes)
    {
        IAsyncResult read = pipe.BeginRead(bytes, 0, bytes.Length, null, null);
        using (WaitHandle wait = read.AsyncWaitHandle)
        {
            if (!wait.WaitOne(1500))
            {
                CancelIoEx(pipe.SafePipeHandle, IntPtr.Zero);
                pipe.EndRead(read);
                throw new IOException("Client timed out.");
            }
            return pipe.EndRead(read) == bytes.Length;
        }
    }

    private byte Request(NamedPipeServerStream pipe)
    {
        int pid;
        if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out pid) || pid <= 0) return 2;
        SafeFileHandle client = OpenProcess(0x101000, false, pid);
        try
        {
            if (!owner.Equals(User(client))) return 2;
            // One atomic request: protocol tag, big-endian port and 256-bit nonce.
            byte[] request = new byte[38];
            if (!Read(pipe, request) || Encoding.ASCII.GetString(request, 0, 4) != "AW11") return 3;
            int port = (request[4] << 8) | request[5];
            if (port == 0) return 0; // status probe only
            if (port < 1024 || stopping.WaitOne(0)) return 3;
            Reap();
            if (worker != null && !worker.WaitForExit(1500)) return 1;
            Finish(false);
            if (WaitForSingleObject(client, 0) != 258) return 2;
            string nonce = BitConverter.ToString(request, 6, 32).Replace("-", "").ToLowerInvariant();
            Launch(pid, port, nonce);
            gui = client;
            client = null;
            return 0;
        }
        finally { if (client != null) client.Dispose(); }
    }

    private void Launch(int pid, int port, string nonce)
    {
        // Windows x64 JOBOBJECT_EXTENDED_LIMIT_INFORMATION. Job closure also
        // covers the PyInstaller child and nested Mihomo process on SCM stop.
        byte[] limits = new byte[144];
        BitConverter.GetBytes(0x2000).CopyTo(limits, 16);
        job = CreateJobObject(IntPtr.Zero, IntPtr.Zero);
        try
        {
            if (job == IntPtr.Zero || !SetInformationJobObject(job, 9, limits, limits.Length))
                throw new InvalidOperationException();
            var info = new ProcessStartInfo(At("AntiWall.TunWorker.exe"))
            {
                WorkingDirectory = ServiceSetup.Root, UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardInput = true
            };
            foreach (string key in new[] {"TEMP", "TMP", "TMPDIR"}) info.EnvironmentVariables[key] = At("runtime");
            info.EnvironmentVariables["PYINSTALLER_RESET_ENVIRONMENT"] = "1";
            worker = Process.Start(info);
            if (!AssignProcessToJobObject(job, worker.Handle))
            {
                worker.Kill();
                throw new InvalidOperationException();
            }
            using (Stream input = worker.StandardInput.BaseStream)
            {
                byte[] line = Encoding.ASCII.GetBytes(pid + " " + port + " " + nonce + "\n");
                input.Write(line, 0, line.Length);
            }
        }
        catch { Finish(false); throw; }
    }

    private void Reap()
    {
        if (worker == null) return;
        if (worker.HasExited) Finish(false);
        else if (WaitForSingleObject(gui, 0) != 258) Finish(true);
    }

    private void Finish(bool grace)
    {
        if (grace && worker != null) worker.WaitForExit(5000);
        if (job != IntPtr.Zero) { CloseHandle(job); job = IntPtr.Zero; }
        if (worker != null) { worker.WaitForExit(1200); worker.Dispose(); worker = null; }
        if (gui != null) { gui.Dispose(); gui = null; }
    }
}
