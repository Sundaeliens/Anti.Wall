"""Cooperative recovery of an updated desktop client launched by Anti.Wall."""

from contextlib import ExitStack
import ctypes
from ctypes import wintypes as w
from dataclasses import dataclass
from pathlib import Path
import time

from antigravity_clients import ClientStillRunning, _GUI_NAMES, app_running
from antigravity_connection_watch import (_CLASH_IMAGES, _WindowsTables, _bind, _owners,
                                           _public_tcp, _store_alias, _process_role, _EXTERNAL)
from antigravity_guard_targets import same_install as _same_install


_SECOND = 10_000_000  # Windows FILETIME ticks
_UPDATE_WINDOW = 120 * _SECOND
_ANTIGRAVITY_STARTUP = 8 * _SECOND
_STABLE_WINDOW = 2 * _SECOND
_WINDOW_LIMIT = 40 * _SECOND
_EXIT_REMINDER = 20 * _SECOND
_EXIT_LIMIT = 120 * _SECOND
_HELPER_GRACE = 12 * _SECOND
_IDLE_RESTART = "未见更新标记或专用端口外连接"


def _now():
    return time.time_ns() // 100 + 116444736000000000


def _fingerprint(image):
    def signature(path):
        info = path.stat()
        return info.st_ino, info.st_size, info.st_mtime_ns

    result = [image, signature(image)]
    # Some Electron updates only replace the resources or the language
    # server. Under a working block no outside socket will give them away.
    for name in ("resources/app.asar", "resources/app/package.json", "resources/bin/language_server.exe"):
        try:
            result.append(signature(image.parent / name))
        except FileNotFoundError:
            result.append(None)
    return tuple(result)


def _proxy_argument(args, port):
    return any(arg.lower() in (f"--proxy-server=http://127.0.0.1:{port}",
                               f"--proxy-server=127.0.0.1:{port}") for arg in args)


@dataclass(frozen=True)
class _Replacement:
    pid: int
    born: int
    window: int
    proxied: bool
    # Without an update marker, require evidence from this process tree.
    outside: str = ""
    image: Path = None


@dataclass
class _Launch:
    process: object
    path: Path
    fingerprint: tuple
    exited: int = 0
    candidate: _Replacement = None
    window_deadline: int = 0
    stable_since: int = 0
    close_sent: int = 0
    reminded: bool = False
    retry_until: int = 0
    long_wait: bool = False
    pending_reason: str = ""
    ambiguous_since: int = 0


@dataclass
class _Adopted:
    """Keep the verified replacement's identity through exit, just like Popen."""
    pid: int
    _handle: int
    api: object

    def poll(self):
        result = self.api.wait(self._handle, 0)
        if result == 258:  # WAIT_TIMEOUT
            return None
        if result == 0:  # WAIT_OBJECT_0
            return 0
        raise OSError("Cannot query updated client")


class _UnicodeString(ctypes.Structure):
    _fields_ = [("length", w.USHORT), ("capacity", w.USHORT), ("text", w.LPVOID)]


class _Windows(_WindowsTables):
    def __init__(self):
        super().__init__()
        user = ctypes.WinDLL("user32", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32")
        self.query = _bind(ctypes.WinDLL("ntdll"), "NtQueryInformationProcess", w.LONG,
                           w.HANDLE, w.ULONG, w.LPVOID, w.ULONG, ctypes.POINTER(w.ULONG))
        self.argv = _bind(ctypes.WinDLL("shell32"), "CommandLineToArgvW", ctypes.POINTER(w.LPWSTR),
                          w.LPCWSTR, ctypes.POINTER(ctypes.c_int))
        self.free = _bind(kernel, "LocalFree", w.LPVOID, w.LPVOID)
        self.wait = _bind(kernel, "WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)
        self.callback = ctypes.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)
        self.enumerate = _bind(user, "EnumWindows", w.BOOL, self.callback, w.LPARAM)
        self.owner = _bind(user, "GetWindowThreadProcessId", w.DWORD, w.HWND, ctypes.POINTER(w.DWORD))
        self.visible = _bind(user, "IsWindowVisible", w.BOOL, w.HWND)
        self.enabled = _bind(user, "IsWindowEnabled", w.BOOL, w.HWND)
        self.window = _bind(user, "GetWindow", w.HWND, w.HWND, w.UINT)
        self.popup = _bind(user, "GetLastActivePopup", w.HWND, w.HWND)
        self.class_name = _bind(user, "GetClassNameW", ctypes.c_int, w.HWND, w.LPWSTR, ctypes.c_int)
        self.post = _bind(user, "PostMessageW", w.BOOL, w.HWND, w.UINT, w.WPARAM, w.LPARAM)

    def image(self, handle):
        length = w.DWORD(32768)
        name = ctypes.create_unicode_buffer(length.value)
        if not self.query_path(handle, 0, name, ctypes.byref(length)):
            raise OSError("Cannot confirm application path")
        return Path(name.value)

    def exit_time(self, process):
        values = [w.FILETIME() for _ in range(4)]
        if not self.times(int(process._handle), *(ctypes.byref(t) for t in values)):
            raise OSError("Cannot confirm application exit time")
        return (values[1].dwHighDateTime << 32) | values[1].dwLowDateTime

    def adopt(self, target, path):
        # SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, no write access.
        with ExitStack() as handles:
            handle = self.open_process(0x101000, False, target.pid)
            if not handle:
                raise OSError("Cannot monitor updated client")
            handles.callback(self.close, handle)
            if self.born(handle) != target.born:
                raise OSError("Updated client changed")
            tracked = _Launch(_Adopted(target.pid, handle, self), path, _fingerprint(self.image(handle)))
            handles.pop_all()
            return tracked

    def arguments(self, handle):
        # ProcessCommandLineInformation. Only queried for a matched replacement;
        # never write arguments, file names or user data to the connection log.
        data = ctypes.create_string_buffer(128 * 1024)
        size = w.ULONG()
        if self.query(handle, 60, data, len(data), ctypes.byref(size)) != 0:
            raise OSError("Process arguments unavailable")
        value = _UnicodeString.from_buffer(data)
        start = ctypes.addressof(data)
        if (not value.length or value.length % 2 or not value.text or
                not start <= value.text <= start + min(size.value, len(data)) - value.length):
            raise ValueError("Invalid command line")
        count = ctypes.c_int()
        argv = self.argv(ctypes.wstring_at(value.text, value.length // 2), ctypes.byref(count))
        if not argv:
            raise OSError("Cannot parse process arguments")
        try:
            return argv[1:count.value]
        finally:
            self.free(argv)

    def main_window(self, pid):
        matches = []

        @self.callback
        def collect(hwnd, _):
            owner = w.DWORD()
            self.owner(hwnd, ctypes.byref(owner))
            if owner.value == pid and self.visible(hwnd) and not self.window(hwnd, 4):  # GW_OWNER
                matches.append(hwnd)
            return True

        if not self.enumerate(collect, 0) or len(matches) != 1:
            return 0
        hwnd = matches[0]
        popup = self.popup(hwnd)
        if popup and popup != hwnd and self.visible(popup):
            return 0  # A save prompt or another active dialog needs user input.
        name = ctypes.create_unicode_buffer(128)
        self.class_name(hwnd, name, len(name))
        return hwnd if self.enabled(hwnd) and name.value == "Chrome_WidgetWin_1" else 0

    def replacement(self, client, tracked, route):
        path, port, core_pid = route
        path = Path(path)
        family = _store_alias(client, path)
        rows = self.processes()
        candidates = []
        tracked.pending_reason = ""
        with ExitStack() as handles:
            for pid, (_, name) in rows.items():
                if name.lower() not in _GUI_NAMES[client] or pid == tracked.process.pid:
                    continue
                handle = self.open_process(0x1000, False, pid)
                if not handle:
                    continue
                handles.callback(self.close, handle)
                born = self.born(handle)
                if not born or not tracked.exited <= born <= tracked.exited + _UPDATE_WINDOW:
                    continue
                if not self.matches_image(pid, client, path, family):
                    continue
                try:
                    args = self.arguments(handle)
                except OSError:
                    if pid not in self.processes():
                        continue  # Short-lived Chromium sub-process disappeared during the sample.
                    raise
                if any(arg == "--type" or arg.startswith("--type=") for arg in args):
                    continue  # Chromium helper, not a desktop window.
                if client == "antigravity" and any(arg == "--import" or arg.startswith("--import=") for arg in args):
                    continue  # Antigravity also runs its Node worker under the desktop EXE.
                image = self.image(handle)
                updated = (_fingerprint(image) != tracked.fingerprint
                           or bool({"--updated", "--squirrel-firstrun"}.intersection(args)))
                candidates.append((pid, born, _proxy_argument(args, port), updated, image))
            if len(candidates) != 1:
                if candidates:
                    tracked.pending_reason = "同一安装位置有多个候选主进程"
                return None
            pid, born, proxied, updated, image = candidates[0]
            outside = ""
            if not proxied:
                pids = _owners(rows, {pid: (client, born)}, lambda p: self.pin(p, handles))
                if pid not in pids:
                    tracked.pending_reason = "无法核实新进程的创建时间"
                    return None
                peers = {}
                proxies = {p for p, (_, name) in rows.items()
                           if name.lower() in _CLASH_IMAGES or name.lower() == "antiwall.core.exe"}
                sockets = self.connections(pids, proxies | {core_pid}, peers, established_only=True)
                # A tool started by a client is neither proof of a successful
                # reattach nor a reason to close its parent's desktop window.
                outside_tools = {p for p in {k[0] for k in peers} | {k[0] for k in sockets or ()}
                                 if p in pids and _process_role(self, p, rows, pids, {pid}, {client: image})
                                 == _EXTERNAL}
                proxied = any(p not in outside_tools and str(address) == "127.0.0.1"
                              and remote == port and peer == core_pid
                              for (p, address, remote), peer in peers.items())
                if not updated and not proxied:
                    # A brief request during startup can end before the Hub is stable.
                    # Carry it only for this same process, and prefer a recovered proxy.
                    previous = tracked.candidate
                    if previous and (previous.pid, previous.born) == (pid, born):
                        outside = previous.outside
                    if not outside and any(key[0] not in outside_tools and peer != core_pid and peer in proxies
                                           for key, peer in peers.items()):
                        outside = "其他本地代理"
                    if not outside and any(p not in outside_tools and _public_tcp(address)
                                           for p, address, _ in sockets or ()):
                        outside = "公网 TCP"
                    if not outside:
                        tracked.pending_reason = _IDLE_RESTART
                        return None
            return _Replacement(pid, born, self.main_window(pid), proxied, outside, image)

    def request_close(self, target):
        with ExitStack() as handles:
            if self.pin(target.pid, handles) != target.born:
                return False
            pid = w.DWORD()
            self.owner(target.window, ctypes.byref(pid))
            return pid.value == target.pid and bool(self.post(target.window, 0x0010, 0, 0))  # WM_CLOSE

    def gone(self, target):
        if target.pid not in self.processes():
            return True
        with ExitStack() as handles:
            born = self.pin(target.pid, handles)
            return bool(born and born != target.born)


class _RecoveryError(RuntimeError):
    """Local diagnostics that contain neither commands nor subscriber data."""


class RecoveryGate:
    """Pin a monitored exit to the same core, subscription ID, node and port."""

    def __init__(self, routes, protection, commands):
        self.routes, self.protection, self.commands = routes, protection, commands
        self.pins = {}

    def _identity(self, client):
        core = self.routes.cores[client]
        choice = self.routes.choice(client)
        if (client not in self.protection.auto or not choice or core.process.poll() is not None
                or core.port != self.routes.ports[client]):
            raise _RecoveryError("原专用端口不可用。")
        return core.process, core.port, self.routes.reference(choice)

    def freeze(self, client):
        if not self.protection.options(client)["locked"]:
            return
        if client not in self.protection.locks:
            raise _RecoveryError("找不到节点锁。")
        self.protection.bind(client, None)
        self.pins[client] = self._identity(client)

    def verify(self, client):
        identity = self._identity(client)
        if client in self.pins and identity != self.pins[client]:
            raise _RecoveryError("更新期间原专用端口、订阅或节点已变化。")
        core = self.routes.cores[client]
        if not core._owns_listener() or core.selected() != self.routes.choice(client):
            raise _RecoveryError("专用端口归属或原节点不一致。")
        return core.process

    def refresh(self, client):
        """Rotate only the paths; a withdrawn permission must stay withdrawn."""
        process = None
        bound = self.protection.previous_binding(client)
        if client not in self.pins and bound is not None and client in self.routes.cores:
            core = self.routes.cores[client]
            if core.process is not bound or core.process.poll() is not None or (
                    core.port != self.routes.ports[client] or
                    not core._owns_listener() or core.selected() != self.routes.choice(client)):
                raise _RecoveryError("刷新防护时无法确认原节点。")
            process = core.process
        return self.protection.renew(client, process)

    def prepare(self, client, *, hold=False, image=None):
        process = self.verify(client)
        if client not in self.pins:
            self.protection.ensure(client, process)
            return self.commands.empty()
        # Verify the exact new image while its port is still closed. The
        # update window must not use a stale or foreign loopback listener.
        if not self.protection.renew(client, None, recheck=True):
            return False
        lock = self.protection.locks[client]
        if image is not None and image != lock.paths[0]:
            raise _RecoveryError("重启进程与已保护的安装路径不符。")
        if not self.commands.empty():
            return False
        process = self.verify(client)
        if not hold:
            self.protection.bind(client, process)
            self.verify(client)
            if not self.commands.empty():
                self.protection.bind(client, None)
                return False
        return True


class AutoReconnect:
    """Called by the proxy worker. No waits or process termination in the polling loop."""

    def __init__(self, *, log=None, warn=None, gate=None):
        self._api = None
        self._tracked = {}
        self._last_close = {}
        self._log = log or (lambda client, message: None)
        self._warn = warn
        self._gate = gate

    def _stop(self, client, notify, reason):
        self.forget(client)
        (self._warn or notify)(client, reason)

    def forget(self, client):
        if self._gate is not None:
            self._gate.pins.pop(client, None)
        tracked = self._tracked.pop(client, None)
        if tracked and isinstance(tracked.process, _Adopted):
            self._api.close(tracked.process._handle)

    def progress(self):
        states = {}
        for client, tracked in self._tracked.items():
            if tracked.retry_until:
                states[client] = "等待后台退出"
            elif tracked.close_sent:
                states[client] = "请完全退出应用" if tracked.reminded else "等待应用退出"
            elif tracked.ambiguous_since:
                states[client] = "等待确认主进程"
            elif tracked.candidate:
                states[client] = "等待窗口就绪"
        return states

    def manual_launch(self, client, path):
        """A normal exit can be followed by a deliberate start during observation."""
        if self._gate is None or client not in self._gate.pins:
            return
        tracked = self._tracked.get(client)
        if (not tracked or tracked.candidate or tracked.pending_reason or tracked.close_sent
                or not path or app_running(client, Path(path))):
            raise ValueError("正在等待原节点接回，请先完全退出客户端。关闭代理开关可取消接回。")
        self._gate.verify(client)
        self.forget(client)

    def track(self, client, process, path):
        if client not in _GUI_NAMES or not process or not path:
            return
        if client in self._tracked and self._tracked[client].process is process:
            return
        self.forget(client)
        try:
            if self._api is None:
                self._api = _Windows()
            signature = _fingerprint(self._api.image(int(process._handle)))
        except (AttributeError, OSError, ValueError) as exc:
            (self._warn or self._log)(client, f"无法启动自动接回跟踪（{type(exc).__name__}），请检查安装路径。")
            return False
        self._tracked[client] = _Launch(process, Path(path), signature)
        self._log(client, f"自动接回已跟踪 PID={process.pid}")

    def poll(self, active, prepare, launch, notify):
        for client, tracked in list(self._tracked.items()):
            route = active.get(client)
            try:
                if not route:
                    self._log(client, "自动接回已停止，专用代理未运行或选项已关闭。")
                    self.forget(client)
                elif route[0] and not _same_install(client, tracked.path, Path(route[0])):
                    self._stop(client, notify, "安装路径变化，已停止自动接回。请检查客户端后手动启动。")
                elif tracked.process.poll() is not None:
                    self._recover(client, tracked, route, prepare, launch, notify)
            except Exception as exc:
                detail = str(exc) if isinstance(exc, _RecoveryError) else type(exc).__name__
                self._stop(client, notify, f"自动接回失败（{detail}），请检查防护并手动启动。")

    def _recover(self, client, tracked, route, prepare, launch, notify):
        api = self._api
        now = _now()
        if tracked.close_sent:
            self._wait_for_exit(client, tracked, route, prepare, launch, notify, now)
            return
        if not tracked.exited:
            tracked.exited = api.exit_time(tracked.process)
            if self._gate is not None:
                self._gate.freeze(client)
            self._log(client, f"原进程 PID={tracked.process.pid} 已退出，自动接回将观察 120 秒。")
        if not tracked.exited <= now <= tracked.exited + _UPDATE_WINDOW:
            if tracked.pending_reason or tracked.candidate:
                reason = tracked.pending_reason or "主窗口未稳定"
                self._stop(client, notify, f"自动接回观察期结束，{reason}。请核对专用代理连接。")
            else:
                self._log(client, "自动接回观察期结束，未发现新主进程。")
                self.forget(client)
            return
        if tracked.candidate and api.gone(tracked.candidate):
            # We never sent WM_CLOSE. Do not undo a user's own exit.
            self.forget(client)
            notify(client, "更新窗口已自行退出，自动接回已停止。")
            return
        previous_reason = tracked.pending_reason
        if route[0]:
            target = api.replacement(client, tracked, route)
        else:
            tracked.pending_reason = "安装期间暂时找不到客户端路径"
            target = None
        if not target:
            tracked.stable_since = 0
            reason = tracked.pending_reason
            if reason and previous_reason != reason:
                self._log(client, f"自动接回等待中，{reason}。")
            if route[0] and reason and reason != _IDLE_RESTART:
                tracked.ambiguous_since = tracked.ambiguous_since or now
                if now - tracked.ambiguous_since >= _WINDOW_LIMIT:
                    self._stop(client, notify, f"{reason}，未自动关窗。请保存工作并完全退出后手动启动。")
            else:
                tracked.ambiguous_since = 0
            return
        tracked.ambiguous_since = 0
        if target.proxied:
            self._adopt(client, target, route, prepare, notify)
            return
        if now - self._last_close.get(client, -_UPDATE_WINDOW) < _UPDATE_WINDOW:
            self._stop(client, notify, "短时间内再次检测到重启，已停止自动接回，请手动检查。")
            return
        if not tracked.candidate:
            # An unmarked client may be idle for a while before its first request.
            start = now if target.outside else target.born
            tracked.window_deadline = min(start + _WINDOW_LIMIT, tracked.exited + _UPDATE_WINDOW)
        if now > tracked.window_deadline:
            self._stop(client, notify, "无法确认单一可关闭的主窗口，请保存工作并完全退出后手动启动。")
            return
        # The first Antigravity window may still be loading or be replaced by
        # the actual Hub. Require the same usable HWND across separate polls.
        previous = tracked.candidate
        if previous and (target.pid, target.born) != (previous.pid, previous.born):
            self._stop(client, notify, "重启期间主进程再次变化，已停止自动关窗，请检查客户端。")
            return
        if not previous:
            reason = f"无更新标记，观察到{target.outside}" if target.outside else "检测到更新"
            notify(client, f"{reason}，新进程 PID={target.pid} 未接入专用代理，等待主窗口稳定。")
        tracked.candidate = target
        if not target.window or (client == "antigravity" and now - target.born < _ANTIGRAVITY_STARTUP):
            tracked.stable_since = 0
            return
        if target != previous or not tracked.stable_since:
            tracked.stable_since = now
            return
        if now - tracked.stable_since < _STABLE_WINDOW:
            return
        if self._gate is not None and client in self._gate.pins:
            if not self._gate.prepare(client, hold=True, image=target.image):
                return
        elif prepare(client) is False:
            return
        # Protection setup can take time. Verify the identical new instance,
        # its routing and its window again immediately before asking it to exit.
        if api.replacement(client, tracked, route) != target or _now() > tracked.window_deadline:
            tracked.stable_since = 0
            return
        if not api.request_close(target):
            self._stop(client, notify, "无法发送正常关闭请求，请完全退出后手动启动。")
            return
        self._last_close[client] = tracked.close_sent = _now()
        notify(client, f"已请求正常关闭更新窗口 PID={target.pid}，等待退出后自动接回。")

    def _adopt(self, client, target, route, prepare, notify):
        if self._gate is not None and client in self._gate.pins:
            if not self._gate.prepare(client, image=target.image):
                return
        elif prepare(client) is False:
            return
        replacement = self._api.adopt(target, Path(route[0]))
        self.forget(client)
        self._tracked[client] = replacement
        notify(client, f"新进程 PID={target.pid} 已带专用代理参数或已连接专用端口，无需重启。")

    def _wait_for_exit(self, client, tracked, route, prepare, launch, notify, now):
        # Post WM_CLOSE only once. A dialog, a tray setting, or a user declining
        # to close must not cause repeated close requests or forced termination.
        elapsed = now - tracked.close_sent
        pinned = self._gate is not None and client in self._gate.pins
        if elapsed > _EXIT_LIMIT or (tracked.retry_until and now > tracked.retry_until):
            if not pinned:
                self._stop(client, notify, "自动接回等待超时。请保存工作、完全退出客户端，再点「启动」。")
                return
            if not tracked.long_wait:
                tracked.long_wait = True
                notify(client, "更新进程仍未完全退出，保留断网保护并持续等待。关闭该应用代理可取消接回。")
        if pinned and tracked.retry_until and now < tracked.retry_until:
            return
        if not self._api.gone(tracked.candidate):
            if route[0] and not tracked.long_wait:
                current = self._api.replacement(client, tracked, route)
                if (current and current.proxied and current.pid == tracked.candidate.pid
                        and current.born == tracked.candidate.born):
                    self._adopt(client, current, route, prepare, notify)
                    return
            if elapsed >= _EXIT_REMINDER and not tracked.reminded:
                tracked.reminded = True
                notify(client, "请保存工作并完全退出客户端（含托盘）。仍在等待自动接回，无需重复启动。")
            return
        if not route[0]:
            return
        if pinned:
            # Check before the first grant as well as after a launch refusal.
            # A tray process can survive the window even without a long wait.
            if app_running(client, Path(route[0])):
                if not tracked.retry_until:
                    notify(client, "主进程已退出，正在等待同名后台程序退出。")
                tracked.retry_until = now + _HELPER_GRACE
                return
            if not self._gate.prepare(client, image=tracked.candidate.image):
                return
        elif prepare(client) is False:
            return
        try:
            if launch(client) is False:
                return  # A failed launch tracker already notified and isolated this client.
        except ClientStillRunning:
            if pinned:
                self._gate.protection.bind(client, None)
            # The desktop's helpers sometimes outlive the GUI. Only retry a
            # proven pre-launch refusal, never an ambiguous Popen failure.
            if not tracked.retry_until:
                tracked.retry_until = _now() + _HELPER_GRACE
                notify(client, "主进程已退出，正在等待同名后台程序退出。")
            elif pinned:
                tracked.retry_until = _now() + _HELPER_GRACE
            return
        if self._tracked.get(client) is tracked:  # launch normally registers its own process.
            self.forget(client)
        notify(client, "已通过专用代理重新启动更新后的客户端，等待实际连接。")
