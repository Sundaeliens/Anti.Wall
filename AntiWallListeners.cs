using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

// Take a fresh snapshot for every policy update. Neither PIDs nor listening
// ports are stable identifiers after an application restarts.
internal static class AntiWallListeners
{
    const int IPv4 = 2, IPv6 = 23, OwnerPidListener = 3, InsufficientBuffer = 122;
    const int QueryLimitedInformation = 0x1000, TokenQuery = 8;
    enum Owner { Other, Client, Core }

    [DllImport("iphlpapi.dll")] static extern int GetExtendedTcpTable(
        [Out] byte[] table, ref int size, bool sort, int family, int tableClass, int reserved);
    [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(int access, bool inherit, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll")] static extern bool ProcessIdToSessionId(int pid, out int session);
    [DllImport("kernel32.dll")] static extern bool GetProcessTimes(
        IntPtr process, out long created, out long exited, out long kernel, out long user);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode)] static extern bool QueryFullProcessImageName(
        IntPtr process, int flags, StringBuilder path, ref int length);
    [DllImport("advapi32.dll")] static extern bool OpenProcessToken(IntPtr process, int access, out IntPtr token);

    static Owner Identify(int pid, HashSet<string> paths, string sid, int sessionId,
                          int corePid, long coreCreated, long snapshotTime, StringBuilder path) {
        if (pid <= 0) return Owner.Other;
        IntPtr process = OpenProcess(QueryLimitedInformation, false, pid);
        if (process == IntPtr.Zero) return Owner.Other;
        try {
            int session, length = path.Capacity;
            long created, exited, kernel, user;
            if (!ProcessIdToSessionId(pid, out session) || session != sessionId ||
                !GetProcessTimes(process, out created, out exited, out kernel, out user) ||
                created <= 0 || created > snapshotTime ||
                !QueryFullProcessImageName(process, 0, path, ref length)) return Owner.Other;
            string image = path.ToString();
            bool core = image.EndsWith(@"\AntiWall.Core.exe", StringComparison.OrdinalIgnoreCase);
            if (core ? (pid != corePid || created != coreCreated) : !paths.Contains(image)) return Owner.Other;
            IntPtr token;
            if (!OpenProcessToken(process, TokenQuery, out token)) return Owner.Other;
            try {
                using (var identity = new WindowsIdentity(token)) {
                    if (identity.User == null || identity.User.Value != sid) return Owner.Other;
                }
            }
            catch (System.Security.SecurityException) { return Owner.Other; }
            catch (UnauthorizedAccessException) { return Owner.Other; }
            catch (ArgumentException) { return Owner.Other; }
            finally { CloseHandle(token); }
            return core ? Owner.Core : Owner.Client;
        } finally { CloseHandle(process); }
    }

    static int[] ReadTable(int family, Func<int,Owner> identify, int reservedPort) {
        // TCP_TABLE_OWNER_PID_LISTENER returns a DWORD count followed by
        // MIB_TCPROW_OWNER_PID (24 bytes) or MIB_TCP6ROW_OWNER_PID (56 bytes).
        bool v4 = family == IPv4;
        int stride = v4 ? 24 : 56, size = 4096;
        for (int attempt = 0; attempt < 3; attempt++) {
            byte[] table = new byte[size];
            int error = GetExtendedTcpTable(table, ref size, false, family, OwnerPidListener, 0);
            if (error == InsufficientBuffer) continue;
            if (error != 0) break;
            int count = BitConverter.ToInt32(table, 0);
            if (count < 0 || count > (table.Length - 4) / stride) break;
            var allowed = new SortedSet<int>();
            var denied = new HashSet<int>();
            for (int row = 4; row < 4 + count * stride; row += stride) {
                // Network byte order in the address and the first two port bytes.
                ulong hi = v4 ? 0 : BitConverter.ToUInt64(table, row);
                ulong lo = v4 ? BitConverter.ToUInt32(table, row + 4) : BitConverter.ToUInt64(table, row + 8);
                bool wildcard = hi == 0 && lo == 0;
                if (!wildcard && (hi != 0 || lo != (v4 ? 0x0100007fUL : 0x0100000000000000UL))) continue;
                int offset = row + (v4 ? 8 : 20);
                int port = (table[offset] << 8) | table[offset + 1];
                if (port == 0) continue;
                Owner owner = wildcard ? Owner.Other : identify(BitConverter.ToInt32(table, row + stride - 4));
                if (port == reservedPort ? (v4 && owner == Owner.Core) : owner == Owner.Client)
                    allowed.Add(port);
                else
                    denied.Add(port);
            }
            // An overlapping wildcard or a second owner using SO_REUSEADDR
            // makes the destination ambiguous, even with an allowed listener.
            allowed.ExceptWith(denied);
            return allowed.ToArray();
        }
        return new int[0];
    }

    public static void Find(string[] paths, string sid, int sessionId, int reservedPort, int corePid,
                            long coreCreated, out int[] v4, out int[] v6) {
        var images = new HashSet<string>(paths, StringComparer.OrdinalIgnoreCase);
        var owners = new Dictionary<int,Owner>();
        var path = new StringBuilder(1024);
        long snapshotTime = DateTime.UtcNow.ToFileTimeUtc();
        Func<int,Owner> identify = pid => {
            Owner owner;
            if (!owners.TryGetValue(pid, out owner))
                owners[pid] = owner = Identify(pid, images, sid, sessionId, corePid, coreCreated, snapshotTime, path);
            return owner;
        };
        v4 = ReadTable(IPv4, identify, reservedPort);
        v6 = ReadTable(IPv6, identify, reservedPort);
    }
}
