"""Short-lived TUN worker. Keep the UI and all launched applications unprivileged."""

from contextlib import ExitStack
import ctypes
from ctypes import wintypes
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
import time

from antigravity_connection_watch import _WindowsTables
from antigravity_node_core import _CORE_IMAGES, core_dir, PRIVATE_CORE_NAME
from antigravity_settings import config_dir
from antigravity_tun_core import TunCore, pinned_engine
from antigravity_tun_status import check_conflicts, tun_ready


_MAX_MESSAGE = 8 * 1024 * 1024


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


def _receive(sock):
    length, = struct.unpack("!I", _read(sock, 4))
    if not 0 < length <= _MAX_MESSAGE:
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
    result = execute(None, "runas", sys.executable, args, str(Path(sys.executable).parent), 0)
    if not result or result <= 32:
        raise RuntimeError("未获得管理员授权或无法启动 TUN 助手。")


def _verify_parent(sock, parent):
    tables = _WindowsTables()
    if not tables.matches_image(parent, None, Path(sys.executable), None):
        raise RuntimeError("TUN 主程序身份校验失败。")
    peers = {}
    tables.connections({os.getpid()}, {parent}, peers)
    server = (os.getpid(), ipaddress.ip_address("127.0.0.1"), sock.getpeername()[1])
    if peers.get(server) != parent:
        raise RuntimeError("无法确认 TUN 连接来自本次启动的程序。")


def _profiles(files):
    # Only a digest from the local subscription cache is accepted. In
    # particular the parent cannot specify an executable or config path.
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


def _decode_plan(plan):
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
    return _profiles(plan["files"]), settings, rules, choices, processes, str(internal)


def _run(sock):
    # EOF is a shutdown signal if the parent process exits abnormally.
    with ExitStack() as stack:
        core = None
        while True:
            if not select.select([sock], [], [], 2)[0]:
                if core and core.process.poll() is not None:
                    break
                continue
            request = _receive(sock)
            cmd = request["command"]
            if cmd == "stop":
                break
            try:
                if cmd == "configure":
                    profiles, settings, rules, choices, processes, image = _decode_plan(request)
                    new = core is None
                    if new:
                        core = stack.enter_context(TunCore(profiles=profiles))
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
        if not ctypes.windll.shell32.IsUserAnAdmin():
            return 3
        with socket.create_connection(("127.0.0.1", int(port)), timeout=8) as sock:
            _verify_parent(sock, int(parent))
            _send(sock, {"ticket": ticket})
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
        self.active = False
        self._last = None
        self.traffic_sample = None

    def __enter__(self):
        check_conflicts()
        with pinned_engine():
            self.image = _CORE_IMAGES.get(core_dir() / "mihomo.exe")
            with socket.socket() as listener:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                listener.bind(("127.0.0.1", 0))
                listener.listen(2)
                ticket = secrets.token_hex(32)
                _start_worker(listener.getsockname()[1], ticket)
                listener.settimeout(25)
                try:
                    sock, _ = listener.accept()
                except TimeoutError:
                    raise RuntimeError("TUN 助手未就绪，请检查管理员授权后重试。") from None
                try:
                    sock.settimeout(8)
                    if not secrets.compare_digest(_receive(sock).get("ticket", ""), ticket):
                        raise RuntimeError("无法验证 TUN 助手。")
                    self.sock = sock
                except BaseException:
                    sock.close()
                    raise
        return self

    def _call(self, command, timeout=40, **params):
        if self.sock is None:
            raise RuntimeError("TUN 助手已停止。")
        try:
            self.sock.settimeout(timeout)
            _send(self.sock, dict(command=command, **params))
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
        if plan != self._last:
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
