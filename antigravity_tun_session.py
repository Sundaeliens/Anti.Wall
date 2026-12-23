"""Short-lived TUN worker. Keep the UI and all launched applications unprivileged."""

from contextlib import ExitStack, nullcontext
import ctypes
from ctypes import wintypes
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time

from antigravity_connection_watch import _WindowsTables
from antigravity_node_core import _CORE_IMAGES, core_dir, PRIVATE_CORE_NAME
from antigravity_settings import config_dir
from antigravity_tun_core import TunCore, pinned_engine
from antigravity_tun_status import check_conflicts, tun_ready


_MAX_MESSAGE = 8 * 1024 * 1024

# Only these fixed messages and numeric Windows codes may cross the
# unauthenticated channel or appear in the connection log.
_HANDSHAKE_ERRORS = {
    "UAC": "Windows 管理员授权已取消。请重新开启 TUN 并确认授权。",
    "LAUNCH": "Windows 未能启动 TUN 助手。请确认 EXE 可以从本机目录运行。",
    "LISTEN": "无法建立本机 127.0.0.1 控制端口。",
    "CALLBACK": "等待 25 秒仍未收到助手连接。请检查授权及助手是否被阻止启动。",
    "ADMIN": "TUN 助手未获得管理员权限。请检查 Windows 授权。",
    "SESSION-QUERY": "无法查询主程序或助手的 Windows 登录会话。",
    "SESSION": "主程序与助手的 Windows 会话不同。请在同一桌面会话中重试。",
    "IMAGE-QUERY": "无法读取或核对主程序文件路径。请将整包解压到本机可读目录。",
    "IMAGE": "主程序与助手的 EXE 路径不一致。请从托盘退出旧版，再启动同一目录的新版。",
    "TCP-TABLE": "Windows 本机 IPv4 连接表读取失败。",
    "PEER": "多次查询仍无法确认本机控制连接两端的端口和进程归属。",
    "VERIFY": "助手校验主程序时发生异常，已停止启动。",
    "EOF": "收到本机连接，但在返回校验结果前连接已断开。",
    "TIMEOUT": "本机连接已建立，等待助手校验结果超时。",
    "REPLY": "助手返回的握手消息格式无效。",
    "TICKET": "助手身份校验未通过。请从托盘退出旧版后重试。",
}


class TunHandshakeError(RuntimeError):
    def __init__(self, code, winerror=None):
        self.code = code
        self.winerror = winerror if type(winerror) is int and 0 < winerror <= 0xffffffff else None
        extra = f" (WinError {self.winerror})" if self.winerror else ""
        super().__init__(f"[TUN-{code}]{extra} {_HANDSHAKE_ERRORS[code]}")


def _send(sock, payload):
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if len(data) > _MAX_MESSAGE:
        raise ValueError("TUN 控制消息过大。")
    sock.sendall(struct.pack("!I", len(data)) + data)


def _read(sock, size):
    result = bytearray()
    while len(result) < size:
        chunk = sock.recv(size - len(result))
        if not chunk:
            raise ConnectionError("TUN 控制连接已关闭。")
        result.extend(chunk)
    return bytes(result)


def _receive(sock, *, limit=None):
    length, = struct.unpack("!I", _read(sock, 4))
    if not 0 < length <= (limit or _MAX_MESSAGE):
        raise ValueError("TUN 控制消息长度异常。")
    return json.loads(_read(sock, length))


def _start_worker(port, ticket):
    # ShellExecute via RunAs shows the normal Windows consent prompt. Only
    # rendezvous details go on the command line, never proxy credentials.
    if not getattr(sys, "frozen", False):
        raise RuntimeError("TUN 需要使用打包后的 Anti.Wall 程序。")
    shell = ctypes.WinDLL("shell32", use_last_error=True)
    execute = shell.ShellExecuteW
    execute.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR,
                        wintypes.LPCWSTR, ctypes.c_int]
    execute.restype = ctypes.c_void_p
    args = subprocess.list2cmdline(["--tun-worker", str(os.getpid()), str(port), ticket])
    ctypes.set_last_error(0)
    result = execute(None, "runas", sys.executable, args, str(Path(sys.executable).parent), 0)
    if not result or result <= 32:
        error = ctypes.get_last_error()
        raise TunHandshakeError("UAC" if error == 1223 else "LAUNCH", error)


def _same_program(actual, expected):
    if actual == expected:
        return True
    # Only one process may use an 8.3 name or the extended DOS prefix.
    # An equal basename or a different hard link is not sufficient.
    def canonical(path):
        resolved = path.resolve(strict=True)
        if re.fullmatch(r"\\\\\?\\[a-zA-Z]:", resolved.drive):
            return Path(str(resolved)[4:])
        return resolved

    return canonical(actual) == canonical(expected) and actual.samefile(expected)


def _verify_parent(sock, parent):
    try:
        tables = _WindowsTables()
        if tables.session is None:
            raise TunHandshakeError("SESSION-QUERY", ctypes.get_last_error())
        session = tables.session_of(parent)
        if session is None:
            raise TunHandshakeError("SESSION-QUERY", ctypes.get_last_error())
        if session != tables.session:
            raise TunHandshakeError("SESSION")
    except OSError as exc:
        raise TunHandshakeError("SESSION-QUERY", exc.winerror) from exc

    handle = tables.open_process(0x1000, False, parent)
    if not handle:
        raise TunHandshakeError("IMAGE-QUERY", ctypes.get_last_error())
    try:
        try:
            matched = _same_program(tables.image_path(handle), Path(sys.executable))
        except (OSError, RuntimeError) as exc:
            raise TunHandshakeError("IMAGE-QUERY", getattr(exc, "winerror", None)) from exc
        if not matched:
            raise TunHandshakeError("IMAGE")
        _verify_peer(tables, sock, parent)
    finally:
        tables.close(handle)


def _verify_peer(tables, sock, parent):
    # The callback is always IPv4. Pin the exact source port as well as
    # the destination. Allow a short delay for both TCP rows to appear.
    loopback = ipaddress.ip_address("127.0.0.1")
    client = os.getpid()
    try:
        local = (loopback, sock.getsockname()[1])
        server = (client, loopback, sock.getpeername()[1])
        for delay in (0, .03, .06, .1, .15, .2):
            if delay:
                time.sleep(delay)
            peers = {}
            tables.connections({client}, {parent}, peers, local_endpoint=local)
            if peers.get(server) == parent:
                return
    except (OSError, ValueError) as exc:
        raise TunHandshakeError("TCP-TABLE", getattr(exc, "winerror", None)) from exc
    raise TunHandshakeError("PEER")


def _worker_handshake(sock, parent, ticket):
    try:
        if not ctypes.windll.shell32.IsUserAnAdmin():
            raise TunHandshakeError("ADMIN")
        _verify_parent(sock, parent)
    except Exception as exc:
        error = exc if isinstance(exc, TunHandshakeError) else TunHandshakeError("VERIFY")
        _send(sock, {"handshake_error": error.code, "winerror": error.winerror})
        return 3 if error.code == "ADMIN" else 5
    _send(sock, {"ticket": ticket})
    return 0


def _read_handshake(sock, ticket):
    try:
        reply = _receive(sock, limit=512)
    except TimeoutError as exc:
        raise TunHandshakeError("TIMEOUT", getattr(exc, "winerror", None)) from exc
    except OSError as exc:
        raise TunHandshakeError("EOF", getattr(exc, "winerror", None)) from exc
    except ValueError as exc:
        raise TunHandshakeError("REPLY") from exc
    if isinstance(reply, dict):
        code = reply.get("handshake_error")
        if (set(reply) == {"handshake_error", "winerror"} and isinstance(code, str)
                and code in _HANDSHAKE_ERRORS):
            raise TunHandshakeError(code, reply["winerror"])
        if set(reply) == {"ticket"} and isinstance(reply["ticket"], str) and reply["ticket"].isascii():
            if not secrets.compare_digest(reply["ticket"], ticket):
                raise TunHandshakeError("TICKET")
            return
    raise TunHandshakeError("REPLY")


def _profiles(files, root=None):
    # Only a digest from the local subscription cache is accepted. In
    # particular the parent cannot specify an executable or config path.
    if root is None:
        root = config_dir() / "providers"
    if not re.fullmatch("[A-Za-z]:", root.drive) or root.resolve() != root:
        raise ValueError("TUN 仅接受本机的订阅缓存目录。")
    result = {}
    for name, digest in files.items():
        if not re.fullmatch("[a-f0-9]{64}", digest):
            raise ValueError("TUN 订阅缓存标识有误。")
        path = root / (digest + ".yaml")
        if not path.is_file() or path.resolve(strict=True) != path:
            raise ValueError("TUN 找不到对应的本地订阅缓存。")
        result[name] = path
    return result


def _decode_plan(plan, cache=None):
    from antigravity_system import validate_rules, validate_settings
    settings = validate_settings(plan["settings"])
    choices = plan["choices"]
    if not all(re.fullmatch("[A-Za-z0-9_-]+", key) for key in choices):
        raise ValueError("应用标识无效。")
    rules = validate_rules(plan["rules"], choices)
    processes = plan["processes"]
    if set(processes) - choices.keys() or "system" in processes:
        raise ValueError("TUN 应用列表无效。")
    internal = Path(plan["internal_image"])
    if (not internal.is_absolute() or not re.fullmatch("[A-Za-z]:", internal.drive)
            or ".." in internal.parts or re.search(r'[\x00-\x1f:*?"<>|]', str(internal)[2:])
            or internal.name != PRIVATE_CORE_NAME or not internal.parent.name.startswith("AntiWall-runtime-")):
        raise ValueError("无法确定专用代理内核的路径。")
    if cache is not None:
        # The service account has a different LOCALAPPDATA. This is a rule
        # literal only, never a directory the elevated worker reads or writes.
        local = Path(plan["user_local"])
        if (not local.is_absolute() or not re.fullmatch("[A-Za-z]:", local.drive)
                or ".." in local.parts or re.search(r'[\x00-\x1f:*?"<>|]', str(local)[2:])):
            raise ValueError("用户应用目录无效。")
        settings["_user_local"] = str(local)
    return _profiles(plan["files"], cache), settings, rules, choices, processes, str(internal)


_MAX_PROVIDER = 16 * 1024 * 1024
_MAX_TRANSFER = 64 * 1024 * 1024


def _provider_bytes(profiles):
    # Read as the interactive user. Never give the service a path to open on
    # the user's behalf. Finish validation before sending the control frame.
    data, total = {}, 0
    for path in profiles.values():
        path = Path(path)
        if path.stem in data:
            continue
        with path.open("rb") as stream:
            raw = stream.read(_MAX_PROVIDER + 1)
        total += len(raw)
        if len(raw) > _MAX_PROVIDER or total > _MAX_TRANSFER:
            raise ValueError("服务模式支持单份订阅不超过 16 MiB，合计不超过 64 MiB。")
        if hashlib.sha256(raw).hexdigest() != path.stem:
            raise ValueError("订阅内容已变化，请刷新订阅后重试。")
        data[path.stem] = raw
    return [data[key] for key in sorted(data)]


def _receive_providers(sock, files, cache):
    total = 0
    for digest in sorted(set(files.values())):
        if not re.fullmatch("[a-f0-9]{64}", digest):
            raise ValueError("TUN 订阅摘要无效。")
        length, = struct.unpack("!I", _read(sock, 4))
        total += length
        if not 0 < length <= _MAX_PROVIDER or total > _MAX_TRANSFER:
            raise ValueError("TUN 订阅长度无效。")
        raw = _read(sock, length)
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("TUN 订阅校验失败。")
        with (cache / (digest + ".yaml")).open("xb") as stream:
            stream.write(raw)


def _run(sock, *, service=False):
    # EOF is a shutdown signal if the parent process exits abnormally.
    with ExitStack() as stack:
        core = None
        bound_adapter = None
        while True:
            if not select.select([sock], [], [], 2)[0]:
                if core and core.process.poll() is not None:
                    break
                continue
            request = _receive(sock)
            cmd = request["command"]
            if cmd == "stop":
                break
            # A bad binary frame makes the stream unusable. Close this
            # session rather than interpreting residual bytes as commands.
            staging = tempfile.TemporaryDirectory(prefix="AntiWall-input-") if (
                service and cmd == "configure") else nullcontext()
            try:
                if cmd == "configure":
                    with staging as folder:
                        cache = Path(folder).resolve() if folder else None
                        if cache is not None:
                            try:
                                _receive_providers(sock, request["files"], cache)
                            except (ValueError, OSError, TypeError, KeyError):
                                _send(sock, {"error": "服务接收订阅失败，已关闭本次连接。"})
                                return
                        profiles, settings, rules, choices, processes, image = _decode_plan(request, cache)
                        adapter = None
                        if "outbound_adapter" in request:
                            from antigravity_outbound import resolve_adapter
                            if not request["outbound_adapter"]:
                                raise ValueError("TUN 物理网卡标识无效。")
                            adapter = resolve_adapter(request["outbound_adapter"])
                        new = core is None
                        if new:
                            candidate = TunCore(profiles=profiles)
                            candidate.interface = adapter.name if adapter else ""
                            core = stack.enter_context(candidate)
                            bound_adapter = adapter
                        elif adapter != bound_adapter:
                            raise ValueError("本次 TUN 会话的物理网卡不可更换。")
                        core.configure(profiles, settings, rules, choices,
                                       tun_apps=processes, internal_image=image)
                    if new:
                        # A closed main window must not trigger late activation.
                        if select.select([sock], [], [], 0)[0]:
                            return
                        core.mount()
                    result = True
                elif cmd == "snapshot" and core is not None:
                    result = core.connection_snapshot()
                else:
                    raise ValueError("TUN 控制命令无效。")
            except Exception as exc:
                message = str(exc) if isinstance(exc, (ValueError, RuntimeError)) else type(exc).__name__
                _send(sock, {"error": message})
                if core is None or not core.mounted or core.process.poll() is not None or not tun_ready():
                    return
            else:
                reply = {"ok": result}
                if cmd == "snapshot" and isinstance(core.traffic_sample, dict):
                    reply["traffic"] = core.traffic_sample
                _send(sock, reply)
    _send(sock, {"ok": True})


def worker_main(parent, port, ticket):
    if not getattr(sys, "frozen", False) or not re.fullmatch("[a-f0-9]{64}", ticket):
        return 2
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=8) as sock:
            failure = _worker_handshake(sock, int(parent), ticket)
            if failure:
                return failure
            sock.settimeout(35)
            try:
                with pinned_engine():
                    _run(sock)
            except Exception as exc:
                _send(sock, {"error": str(exc) if isinstance(exc, RuntimeError) else "TUN 助手启动或通信失败。"})
                return 4
        return 0
    except Exception:
        return 5


class TunSession:
    """No adapter is created until the first complete configuration succeeds."""

    def __init__(self):
        self.sock = None
        self.service = False
        self.active = False
        self._last = None
        self.adapter_id = ""
        self.traffic_sample = None

    def __enter__(self):
        from antigravity_tun_service import enabled, launch
        check_conflicts()
        self.service = enabled()
        with pinned_engine():
            self.image = _CORE_IMAGES.get(core_dir() / "mihomo.exe")
            with socket.socket() as listener:
                try:
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                    listener.bind(("127.0.0.1", 0))
                    listener.listen(2)
                except OSError as exc:
                    raise TunHandshakeError("LISTEN", exc.winerror) from exc
                ticket = secrets.token_hex(32)
                start = launch if self.service else _start_worker
                start(listener.getsockname()[1], ticket)
                listener.settimeout(25)
                try:
                    sock, _ = listener.accept()
                except TimeoutError:
                    raise TunHandshakeError("CALLBACK") from None
                except OSError as exc:
                    raise TunHandshakeError("LISTEN", exc.winerror) from exc
                try:
                    sock.settimeout(8)
                    _read_handshake(sock, ticket)
                    self.sock = sock
                except BaseException:
                    sock.close()
                    raise
        return self

    def _call(self, command, timeout=40, *, providers=(), **params):
        if self.sock is None:
            raise RuntimeError("TUN 助手已停止。")
        try:
            self.sock.settimeout(timeout)
            _send(self.sock, dict(command=command, **params))
            for raw in providers:
                self.sock.sendall(struct.pack("!I", len(raw)))
                self.sock.sendall(raw)
            reply = _receive(self.sock)
        except (OSError, ValueError) as exc:
            self.sock.close()
            self.sock = None
            raise RuntimeError("TUN 控制连接中断，已请求助手释放网卡。") from exc
        if "error" in reply:
            raise RuntimeError("TUN · " + reply["error"])
        if command == "snapshot":
            self.traffic_sample = reply.get("traffic")
        return reply["ok"]

    def configure(self, profiles, settings, rules, choices, *, tun_apps):
        plan = dict(files={k: Path(p).stem for k, p in profiles.items()},
                    settings=settings, rules=rules, choices=choices,
                    processes=tun_apps, internal_image=str(self.image))
        if self.adapter_id:
            plan["outbound_adapter"] = self.adapter_id
        if plan != self._last:
            if self.service:
                self._call("configure", **plan, user_local=os.environ["LOCALAPPDATA"],
                           providers=_provider_bytes(profiles))
            else:
                self._call("configure", **plan)
            self._last = plan
            self.active = True

    def connection_snapshot(self):
        self.traffic_sample = None
        return self._call("snapshot", timeout=4)

    def healthy(self):
        return bool(self.sock and not select.select([self.sock], [], [], 0)[0] and tun_ready())

    def __exit__(self, exc_type, exc, tb):
        if self.sock:
            try:
                self._call("stop", timeout=12)
            except RuntimeError:
                pass
            finally:
                if self.sock:
                    self.sock.close()
                    self.sock = None
        if self.active:
            until = time.monotonic() + 4
            while tun_ready():
                if time.monotonic() >= until:
                    raise RuntimeError("已请求关闭，但仍检测到 AntiWallTun 路由，请检查网卡状态。")
                time.sleep(.15)
            self.active = False
