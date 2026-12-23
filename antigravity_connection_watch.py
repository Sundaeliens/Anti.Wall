"""Sample Windows TCP routes and public peers of selected desktop clients."""

from collections import defaultdict, deque
from contextlib import ExitStack
import ctypes
from ctypes import wintypes as w
from functools import cache
import ipaddress
import os
from pathlib import Path
import socket
import time
from typing import NamedTuple

from antigravity_clients import _GUI_NAMES, _PACKAGES
from antigravity_guard_targets import _HELPERS, installed_helpers


_CLASH_IMAGES = {"verge-mihomo.exe", "verge-mihomo-alpha.exe", "mihomo.exe", "clash.exe",
                 "clash-meta.exe", "clash-win64.exe"}
_TOOLS = _CLASH_IMAGES | {"python.exe", "pythonw.exe", "unity.exe", "unitypackagemanager.exe",
                          "antiwall.core.exe", "powershell.exe", "pwsh.exe", "git.exe"}
_EXTERNAL = "外部子进程"
_MAIN = "主程序"
_BUNDLED = "内置组件"
_UNKNOWN = "待核实组件"
_V4_ANY = ipaddress.ip_address("0.0.0.0")
_V6_ANY = ipaddress.ip_address("::")


def _public_tcp(address):
    return (address.is_global and not address.is_multicast
            and not (address.version == 6 and address.is_site_local))


class RouteAlert(NamedTuple):
    text: str
    check_only: bool = False


class ConnectionInfo(NamedTuple):
    choice: tuple | None = None
    connected: bool = False
    last_connected: float | None = None
    sampling_failed: bool = False
    alert: RouteAlert | None = None
    recovery: str = ""
    children: tuple = ()


def _store_alias(client, path):
    if client not in _PACKAGES:
        return None
    family, aliases = _PACKAGES[client]
    directory = Path(os.environ["LOCALAPPDATA"]) / "Microsoft/WindowsApps"
    if path.parent in (directory, directory / family) and path.name.lower() in aliases:
        return family
    return None


class _ProcessEntry(ctypes.Structure):
    _fields_ = [
        ("size", w.DWORD), ("usage", w.DWORD), ("pid", w.DWORD),
        ("heap", ctypes.c_size_t), ("module", w.DWORD), ("threads", w.DWORD),
        ("parent", w.DWORD), ("priority", w.LONG), ("flags", w.DWORD),
        ("name", w.WCHAR * 260),
    ]


class _Tcp4(ctypes.Structure):
    _fields_ = [
        ("state", w.DWORD), ("local", ctypes.c_ubyte * 4), ("local_port", w.DWORD),
        ("remote", ctypes.c_ubyte * 4), ("remote_port", w.DWORD), ("pid", w.DWORD),
    ]


class _Tcp6(ctypes.Structure):
    _fields_ = [
        ("local", ctypes.c_ubyte * 16), ("local_scope", w.DWORD), ("local_port", w.DWORD),
        ("remote", ctypes.c_ubyte * 16), ("remote_scope", w.DWORD), ("remote_port", w.DWORD),
        ("state", w.DWORD), ("pid", w.DWORD),
    ]


class _Udp4(ctypes.Structure):
    _fields_ = [("local", w.DWORD), ("port", w.DWORD), ("pid", w.DWORD)]


class _Udp6(ctypes.Structure):
    _fields_ = [("local", ctypes.c_ubyte * 16), ("scope", w.DWORD), ("port", w.DWORD), ("pid", w.DWORD)]


def _bind(dll, name, result, *args):
    function = getattr(dll, name)
    function.argtypes, function.restype = args, result
    return function


class _WindowsTables:
    def __init__(self):
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        iphelper = ctypes.WinDLL("iphlpapi")
        ptr = ctypes.POINTER
        self.snapshot = _bind(kernel, "CreateToolhelp32Snapshot", w.HANDLE, w.DWORD, w.DWORD)
        self.first = _bind(kernel, "Process32FirstW", w.BOOL, w.HANDLE, ptr(_ProcessEntry))
        self.next = _bind(kernel, "Process32NextW", w.BOOL, w.HANDLE, ptr(_ProcessEntry))
        self.close = _bind(kernel, "CloseHandle", w.BOOL, w.HANDLE)
        self.open_process = _bind(kernel, "OpenProcess", w.HANDLE, w.DWORD, w.BOOL, w.DWORD)
        self.times = _bind(kernel, "GetProcessTimes", w.BOOL, w.HANDLE, *([ptr(w.FILETIME)] * 4))
        self.query_path = _bind(kernel, "QueryFullProcessImageNameW", w.BOOL, w.HANDLE,
                                w.DWORD, w.LPWSTR, ptr(w.DWORD))
        self.query_family = _bind(kernel, "GetPackageFamilyName", w.LONG, w.HANDLE, ptr(w.UINT), w.LPWSTR)
        self.session_id = _bind(kernel, "ProcessIdToSessionId", w.BOOL, w.DWORD, ptr(w.DWORD))
        self.session = self.session_of(os.getpid())
        self.tcp = _bind(iphelper, "GetExtendedTcpTable", w.DWORD, w.LPVOID, ptr(w.DWORD),
                         w.BOOL, w.ULONG, w.DWORD, w.ULONG)
        self.udp = _bind(iphelper, "GetExtendedUdpTable", w.DWORD, w.LPVOID, ptr(w.DWORD),
                         w.BOOL, w.ULONG, w.DWORD, w.ULONG)

    def udp_counts(self, identities):
        """Windows reports bound local sockets, not a remote address or a leak verdict."""
        with ExitStack() as handles:
            pids = {pid for pid, born in identities.items() if born and self.pin(pid, handles) == born}
            if not pids:
                return None
            counts = []
            for family, row in ((socket.AF_INET, _Udp4), (socket.AF_INET6, _Udp6)):
                size, buffer = w.DWORD(), None
                for _ in range(5):
                    error = self.udp(buffer, ctypes.byref(size), False, family, 1, 0)  # UDP_TABLE_OWNER_PID
                    if error == 122:
                        buffer = ctypes.create_string_buffer(size.value)
                        continue
                    if error:
                        raise ctypes.WinError(error)
                    break
                else:
                    raise OSError("UDP table changed during sampling")
                count = w.DWORD.from_buffer(buffer).value
                if 4 + count * ctypes.sizeof(row) > len(buffer):
                    raise ValueError("Incomplete UDP table")
                counts.append(sum(entry.pid in pids for entry in (row * count).from_buffer(buffer, 4)))
            return tuple(counts)

    def processes(self):
        handle = self.snapshot(0x2, 0)  # TH32CS_SNAPPROCESS
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        rows = {}
        try:
            entry = _ProcessEntry()
            entry.size = ctypes.sizeof(entry)
            more = self.first(handle, ctypes.byref(entry))
            while more:
                rows[entry.pid] = (entry.parent, entry.name)
                more = self.next(handle, ctypes.byref(entry))
            if ctypes.get_last_error() != 18:  # ERROR_NO_MORE_FILES
                raise ctypes.WinError(ctypes.get_last_error())
            return rows
        finally:
            self.close(handle)

    def born(self, handle):
        times = [w.FILETIME() for _ in range(4)]
        if not self.times(handle, *(ctypes.byref(value) for value in times)):
            return None
        return (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime

    def pin(self, pid, handles):
        handle = self.open_process(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if handle:
            handles.callback(self.close, handle)
            return self.born(handle)
        return None  # Process already exited or its identity is inaccessible.

    def session_of(self, pid):
        value = w.DWORD()
        return value.value if self.session_id(pid, ctypes.byref(value)) else None

    def image_path(self, handle):
        length = w.DWORD(32768)
        image = ctypes.create_unicode_buffer(length.value)
        if not self.query_path(handle, 0, image, ctypes.byref(length)):
            raise ctypes.WinError(ctypes.get_last_error())
        return Path(image.value)

    def process_path(self, pid):
        handle = self.open_process(0x1000, False, pid)
        if handle:
            try:
                return self.image_path(handle)
            except OSError:
                return None
            finally:
                self.close(handle)

    def matches_image(self, pid, client, path, family):
        if self.session is None or self.session_of(pid) != self.session:
            return False
        handle = self.open_process(0x1000, False, pid)
        if not handle:
            return False
        try:
            try:
                actual = self.image_path(handle)
            except OSError:
                return False
            if actual == path:
                return True
            if not family or actual.parent.name.lower() != "app" or actual.name.lower() not in _GUI_NAMES[client]:
                return False
            size = w.UINT(256)
            name = ctypes.create_unicode_buffer(size.value)
            return self.query_family(handle, ctypes.byref(size), name) == 0 and name.value == family
        finally:
            self.close(handle)

    def connections(self, pids, proxy_pids=(), peer_pids=None, *, local_endpoint=None, established_only=False):
        result = set()
        local_clients, local_proxies = {}, {}
        # A proxy can itself be the client of a local development server.
        # Require that it owns the listening end. The TUN control handshake
        # checks a specific endpoint and can already have closed its listener.
        need_listener = bool(proxy_pids and peer_pids is not None and local_endpoint is None)
        listening = set()
        states = (5,) if established_only else (3, 5)  # ESTABLISHED, optionally SYN_SENT
        for version, family, row_type in ((4, socket.AF_INET, _Tcp4), (6, socket.AF_INET6, _Tcp6)):
            if local_endpoint is not None and version != local_endpoint[0].version:
                continue
            size = w.DWORD()
            buffer = None
            for _ in range(5):
                error = self.tcp(buffer, ctypes.byref(size), False, family, 5 if need_listener else 4, 0)
                if error == 122:  # ERROR_INSUFFICIENT_BUFFER; table may grow between calls.
                    buffer = ctypes.create_string_buffer(size.value)
                    continue
                if error:
                    raise ctypes.WinError(error)
                break
            else:
                raise OSError("TCP table changed during sampling")
            count = w.DWORD.from_buffer(buffer).value
            offset = ctypes.sizeof(w.DWORD)
            stride = ctypes.sizeof(row_type)
            if offset + count * stride > len(buffer):
                raise ValueError("Incomplete TCP table")
            for index in range(count):
                row = row_type.from_buffer(buffer, offset + index * stride)
                if need_listener and row.state == 2 and row.pid in proxy_pids:
                    host = ipaddress.ip_address(bytes(row.local))
                    if host.version == 6 and host.ipv4_mapped:
                        host = host.ipv4_mapped
                    if host.is_loopback or host.is_unspecified:
                        listening.add((row.pid, socket.ntohs(row.local_port & 0xffff), host))
                    continue
                if row.state not in states or (row.pid not in pids and row.pid not in proxy_pids):
                    continue
                address = ipaddress.ip_address(bytes(row.remote))
                if address.version == 6:
                    if address.ipv4_mapped:
                        address = address.ipv4_mapped
                    elif row.remote_scope:
                        address = ipaddress.ip_address(f"{address}%{row.remote_scope}")
                endpoint = (row.pid, address, socket.ntohs(row.remote_port & 0xffff))
                if row.pid in pids:
                    result.add(endpoint)
                if peer_pids is not None and address.is_loopback and row.state == 5:
                    # Match both directions of this exact established TCP connection. An
                    # ordinary IPC server using a familiar proxy port is not evidence.
                    local_ip = ipaddress.ip_address(bytes(row.local))
                    if local_ip.version == 6 and local_ip.ipv4_mapped:
                        local_ip = local_ip.ipv4_mapped
                    local = (local_ip, socket.ntohs(row.local_port & 0xffff))
                    remote = endpoint[1:]
                    if row.pid in pids and (local_endpoint is None or local == local_endpoint):
                        local_clients[local, remote] = endpoint
                    if row.pid in proxy_pids:
                        local_proxies[remote, local] = row.pid
        if peer_pids is not None:
            for pair in local_clients.keys() & local_proxies.keys():
                peer = local_proxies[pair]
                host, port = pair[1]
                # A dual-stack listener on :: can accept IPv4 loopback, too.
                hosts = (host, _V4_ANY, _V6_ANY) if host.version == 4 else (host, _V6_ANY)
                if not need_listener or any((peer, port, addr) in listening for addr in hosts):
                    peer_pids[local_clients[pair]] = peer
        return result


def _installations(rows, paths, launched, identity, matches_image):
    candidates = defaultdict(list)
    for client, value in paths.items():
        if not value:
            continue
        path = Path(value)
        family = _store_alias(client, path)
        names = _GUI_NAMES[client] if family else {path.name.lower()}
        for name in names:
            candidates[name].append((client, path, family))
    if not candidates:
        return
    for pid, (_, name) in rows.items():
        if pid in launched:
            continue
        for client, path, family in candidates.get(name.lower(), ()):
            born = identity(pid)
            if born is not None and matches_image(pid, client, path, family):
                yield pid, (client, born)
                break


def _owners(rows, seeds, identity, previous=None):
    """Attribute only while an observed parent/child identity still matches its creation time."""
    children = defaultdict(list)
    for pid, (parent, _) in rows.items():
        children[parent].append(pid)
    owners = {pid: (client, born) for pid, (client, born) in seeds.items()
              if pid in rows and identity(pid) == born}
    pending = deque(owners)
    while pending:
        parent = pending.popleft()
        client, parent_born = owners[parent]
        for pid in children[parent]:
            if pid in owners:
                continue
            born = identity(pid)
            if born is not None and born >= parent_born:
                owners[pid] = (client, born)
                pending.append(pid)
    # A surviving helper may lose its parent between polls. Prefer a newly
    # verified application's tree over the helper's previous attribution.
    if previous:
        retained = {pid: owner for pid, owner in previous.items() if pid in rows and pid not in owners}
        if retained:
            return _owners(rows, {**retained, **owners}, identity)
    return owners


def _process_role(api, pid, rows, owners, roots, paths):
    """Only downgrade an outside tool. Unreadable helpers remain high priority."""
    client, born = owners[pid]
    parent, name = rows[pid]
    if pid in roots:
        owner = owners.get(parent)
        return _BUNDLED if owner and owner[0] == client and owner[1] <= born else _MAIN
    if client not in _HELPERS:
        return _UNKNOWN
    actual = api.process_path(pid)
    main = paths.get(client)
    if not isinstance(actual, Path) or not isinstance(main, Path):
        return _EXTERNAL if name.lower() in _TOOLS else _UNKNOWN
    if actual == main or actual in (main.parent / rel for rel in _HELPERS[client]):
        return _BUNDLED
    if actual.is_relative_to(main.parent):
        return _BUNDLED
    # Some official runtimes (CUA, Claude) live outside the desktop folder.
    if name.lower() in _GUI_NAMES[client] | {Path(rel).name.lower() for rel in _HELPERS[client]}:
        try:
            return _BUNDLED if actual in installed_helpers(client, main) else _UNKNOWN
        except (ValueError, OSError):
            return _UNKNOWN
    return _EXTERNAL


class ConnectionWatch:
    def __init__(self):
        self._api = None
        self._roots = {}
        self._known = {}
        self._seen = set()
        self._monitor_paths = {}
        self._monitor_known = {}
        self._public_seen = set()
        self.monitor_error = ""
        self._error = ""
        self._next_poll = 0.0
        self.other_proxies = {}
        self.public_tcp = set()
        self._public_roles = {}
        self._child_routes = {}
        self._roles = {}
        self.connected = set()
        self._listeners = {}
        self._last_connected = {}
        self._sampling_failed = False

    def snapshot(self, *, tun_active, recovery):
        alerts = self.alerts(tun_active=tun_active)
        return {client: ConnectionInfo(choice, client in self.connected, self._last_connected.get(client),
                                       self._sampling_failed, alerts.get(client), recovery.get(client, ""),
                                       self._child_routes.get(client, ()))
                for client, (port, pid, choice) in self._listeners.items()}

    def identities(self, client):
        if self._sampling_failed:
            return {}
        return {pid: born for pid, (key, born) in self._known.items() if key == client}

    def alerts(self, *, tun_active):
        # A public socket peer alone cannot identify the outbound node of a TUN flow.
        public = RouteAlert("公网 TCP·TUN 待核", True) if tun_active else RouteAlert("发现公网 TCP")
        result = {}
        for client in self.public_tcp:
            role = self._public_roles.get(client)
            result[client] = (RouteAlert(role + "外联") if not tun_active and role in (_MAIN, _BUNDLED)
                              else public)
        for client, peer in self.other_proxies.items():
            if peer == "系统入口":
                # The shared listener can still select this app's own node.
                if client not in self.public_tcp:
                    result[client] = RouteAlert("系统入口·待核", True)
            else:
                result[client] = RouteAlert("其他代理 + 公网" if client in self.public_tcp else peer)
        for client in self._child_routes:
            result.setdefault(client, RouteAlert("子进程外联", True))
        return result

    def track(self, client, popen):
        if popen is not None:
            self._roots[client] = popen
            self._next_poll = 0.0

    def poll(self, journal, ports, *, active_paths=None, core_pids=None, choices=None,
             monitor_paths=None, on_public=None):
        now = time.monotonic()
        paths = monitor_paths if on_public is not None and monitor_paths else {}
        if paths != self._monitor_paths:
            unchanged = {c for c in paths if c in self._monitor_paths and paths[c] == self._monitor_paths[c]}
            self._monitor_known = {pid: owner for pid, owner in self._monitor_known.items() if owner[0] in unchanged}
            self._public_seen = {key for key in self._public_seen if key[0] in unchanged}
            self._monitor_paths = dict(paths)
            self.monitor_error = ""
            self._next_poll = 0
        active = ports if active_paths is None else active_paths.keys() & ports.keys()
        listeners = {c: (ports[c], (core_pids or {}).get(c), (choices or {}).get(c)) for c in active}
        if listeners != self._listeners:
            # Switching a node can reuse the same port and process. Never carry
            # an earlier observation into a new dedicated listener or choice.
            self._last_connected = {c: stamp for c, stamp in self._last_connected.items()
                                    if c in listeners and listeners[c] == self._listeners.get(c)}
            self._listeners = listeners
            self._next_poll = 0
        self.connected.intersection_update(active)
        self.public_tcp.intersection_update(active)
        self._child_routes = {c: value for c, value in self._child_routes.items() if c in active}
        self.other_proxies = {c: value for c, value in self.other_proxies.items() if c in active}
        check_routes = bool(active_paths or self._known or self._roots)
        if (not check_routes and not paths) or now < self._next_poll:
            return
        self._next_poll = now + 3
        try:
            if self._api is None:
                self._api = _WindowsTables()
            self._sample(journal, ports, active_paths, core_pids, on_public)
        except Exception as exc:
            if paths:
                self.monitor_error = "进程 TCP 采样失败，公网记录可能不全。"
            if not check_routes:
                return
            self._sampling_failed = True
            self.other_proxies.clear()
            self.public_tcp.clear()
            self._child_routes.clear()
            self.connected.clear()
            # Observability is optional; API/access failures must not break the proxy worker.
            code = getattr(exc, "winerror", None) or getattr(exc, "errno", None) or ""
            error = f"{type(exc).__name__} {code}".strip()
            if self._error != error and journal.event(None, "进程 TCP 采样失败", detail=error):
                self._error = error
        else:
            self.monitor_error = ""
            if not check_routes:
                return
            self._sampling_failed = False
            self._last_connected.update(dict.fromkeys(self.connected, time.time()))
            if self._error and journal.event(None, "进程 TCP 采样恢复"):
                self._error = ""

    def _sample(self, journal, ports, active_paths, core_pids, on_public):
        api = self._api
        rows = api.processes()
        seeds = {}
        exited = {}
        for client, process in list(self._roots.items()):
            if client not in ports:
                del self._roots[client]
                continue
            if process.poll() is not None:
                del self._roots[client]
                exited[client] = process.pid
                continue
            born = api.born(int(process._handle))
            if born is None:
                raise OSError("Cannot identify launched process")
            seeds[process.pid] = (client, born)
        with ExitStack() as handles:
            created = {}

            def identity(pid):
                if pid not in created:
                    created[pid] = api.pin(pid, handles)
                return created[pid]

            # Use the same pinned processes and image checks for both views. A
            # nested monitor-only app must not change the existing route owner.
            matches = cache(api.matches_image)
            paths = {c: path for c, path in (active_paths or {}).items() if c in ports}
            installations = dict(_installations(rows, paths, seeds, identity, matches))
            retained = {pid: owner for pid, owner in self._known.items() if owner[0] in ports and
                        (active_paths is None or owner[0] in active_paths or owner[0] in self._roots)}
            owners = _owners(rows, seeds | installations, identity, retained)
            monitored = {}
            if self._monitor_paths:
                roots = {pid: owner for pid, owner in seeds.items() if owner[0] in self._monitor_paths}
                roots.update(_installations(rows, self._monitor_paths, seeds, identity, matches))
                monitored = _owners(rows, roots, identity, self._monitor_known)
            discovered = {}
            for pid, (client, born) in installations.items():
                if self._known.get(pid) == (client, born):
                    continue
                parent = owners.get(rows[pid][0])
                if parent and parent[0] == client and parent[1] <= born:
                    continue
                if client not in discovered or born < discovered[client][0]:
                    discovered[client] = (born, pid)
            proxy_pids = {pid for pid, (_, name) in rows.items()
                          if name.lower() in _CLASH_IMAGES or name.lower() == "antiwall.core.exe"}
            expected_pids = core_pids or {}
            proxy_pids.update(expected_pids.values())
            peer_pids = {}
            pids = owners | monitored
            sockets = api.connections(pids, proxy_pids, peer_pids) if pids else ()
            roots = seeds | installations
            images = dict(paths)
            roles = {}
            for pid in {p for p, _, _ in sockets if p in owners}:
                client, born = owners[pid]
                key = pid, client, born
                if key in self._roles:
                    roles[key] = self._roles[key]
                    continue
                if pid not in roots and client in _HELPERS:
                    main = images.get(client)
                    if not main or _store_alias(client, Path(main)):
                        root = next((p for p, (c, _) in roots.items() if c == client), None)
                        images[client] = api.process_path(root) if root else None
                roles[key] = _process_role(api, pid, rows, owners, roots, images)
            self._roles = roles
            # Disabling a listener or losing PROCESS_QUERY access is not
            # evidence of exit. Check each previously pinned PID and birth.
            uncertain = {c for pid, (c, born) in self._known.items()
                         if pid in rows and pid not in owners and identity(pid) in (None, born)}
        self._monitor_known = monitored
        previous_clients = {client for client, _ in self._known.values()}
        self._known = owners
        for client, pid in exited.items():
            journal.event(client, "从 Anti.Wall 启动的进程已退出", detail=f"PID={pid}")
        current_clients = {client for client, _ in owners.values()}
        for client in (previous_clients & ports.keys()) - current_clients - exited.keys():
            if active_paths is not None and client not in active_paths:
                journal.event(client, "专用代理已关闭，停止监测客户端连接")
            elif client in uncertain:
                journal.event(client, "暂时无法核实进程状态，未确认退出")
            else:
                journal.event(client, "已跟踪的客户端进程均已退出")
        for client, (_, pid) in discovered.items():
            journal.event(client, "检测到独立启动的客户端进程", detail=f"PID={pid}；已按安装路径恢复监测")
        current = set()
        observed = set()
        other_proxies = {}
        public_tcp = set()
        public_roles, children = {}, defaultdict(set)
        connected = set()
        for pid, address, port in sorted(sockets, key=lambda s: (s[0], str(s[1]), s[2])):
            if pid in monitored and _public_tcp(address):
                client, born = monitored[pid]
                endpoint = (client, born, pid, address, port)
                observed.add(endpoint)
                if endpoint not in self._public_seen:
                    try:
                        on_public(client, str(address), port, Path(rows[pid][1]).name, pid)
                    except Exception:
                        # Domain reporting cannot invalidate a successful route sample.
                        pass
            if pid not in owners:
                continue
            client, born = owners[pid]
            role = roles[pid, client, born]
            child = role == _EXTERNAL
            proxy_port = ports.get(client)
            peer = peer_pids.get((pid, address, port))
            other = None
            public = False
            active = active_paths is None or client in active_paths
            if address.is_loopback:
                image = rows.get(peer, (None, ""))[1].lower()
                own_endpoint = port == proxy_port and str(address) == "127.0.0.1"
                expected = expected_pids.get(client)
                own_peer = (peer is not None and expected == peer if core_pids is not None
                            else image == "antiwall.core.exe")
                if own_endpoint and own_peer:
                    if active and not child:
                        connected.add(client)
                elif peer is not None and (image == "antiwall.core.exe" or peer in expected_pids.values()):
                    other = "Anti.Wall"
                elif image in _CLASH_IMAGES:
                    other = "Clash"
                else:
                    continue  # Unverified private port, incomplete handshake or ordinary IPC.
                if other and active and not child:
                    # Use the listener's verified owner. A familiar port number alone
                    # does not establish that this instance will apply its process rules.
                    label = "系统入口" if peer == expected_pids.get("system") else f"{other} :{port}"
                    if other_proxies.setdefault(client, label) != label:
                        other_proxies[client] = "多个本地代理"
            else:
                public = _public_tcp(address)
                if public and active and not child:
                    public_tcp.add(client)
                    if role == _MAIN or public_roles.get(client) not in (_MAIN, _BUNDLED):
                        public_roles[client] = role
            if child and active and (public or other):
                children[client].add(f"{rows[pid][1]} (PID {pid})")
            expected_port = proxy_port if active else None
            key = (client, born, pid, address, port, other, expected_port)
            if key not in self._seen:
                host = f"[{address}]" if address.version == 6 else str(address)
                detail = f"归属={role}；进程={rows[pid][1]} PID={pid} 对端={host}:{port}"
                if other:
                    action = "进程连接其他本地代理"
                    detail += f"；{other}（{rows.get(peer, (None, ''))[1]}）"
                elif address.is_loopback:
                    action = "进程连接专用端口"
                else:
                    action = "观察到非回环 TCP"
                    detail += "（公网对端，可能经过系统网络转发，实际出口待核）" if public else "（局域网或特殊地址）"
                own = address.is_loopback and not other
                if not own and expected_port is not None:
                    detail += f"；期望专用端口=127.0.0.1:{expected_port}"
                if not journal.event(client, action, port=port if own else None, detail=detail):
                    continue
            current.add(key)
        for client in self.other_proxies.keys() - other_proxies.keys():
            journal.event(client, "当前未再观察到其他本地代理连接")
        for client in self.public_tcp - public_tcp:
            journal.event(client, "当前未再观察到公网 TCP 连接")
        self.other_proxies = other_proxies
        self._public_roles = public_roles
        self._child_routes = {c: tuple(sorted(items)) for c, items in children.items()}
        self.public_tcp = public_tcp
        self.connected = connected
        self._seen = current
        self._public_seen = observed
