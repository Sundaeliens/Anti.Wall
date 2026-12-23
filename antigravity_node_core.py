"""Independent loopback proxy instances for desktop clients on Windows."""

import atexit
from contextlib import ExitStack
import ctypes
from ctypes import wintypes
import hashlib
import http.client
import json
import msvcrt
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
from threading import Lock
import time
from urllib.parse import quote, urlencode

from antigravity_clients import CLIENT_NAMES, launch_client
from antigravity_route_log import connection_host
from antigravity_settings import configured_app_path, config_dir


def core_dir():
    return config_dir().parent / "core"


HIDDEN = subprocess.CREATE_NO_WINDOW
PRIVATE_CORE_NAME = "AntiWall.Core.exe"
DELAY_URL = "https://www.gstatic.com/generate_204"
DELAY_TIMEOUT_MS = 5000
# These subscriptions publish account notices as proxy entries alongside their nodes.
NOTICE_PREFIXES = ("剩余流量：", "套餐到期：", "距离下次重置剩余：", "未出现节点或超时请看官网公告",
                   "建议：感到卡顿", "放丢失官网", "防丢失官网", "https://", "http://")


def _open_read_only(path):
    """Hold a file open with Windows write/delete sharing disabled."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    open_file = kernel.CreateFileW
    open_file.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                          wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    open_file.restype = wintypes.HANDLE
    handle = open_file(str(path), 0x80000000, 1, None, 3, 0, None)  # READ, SHARE_READ, OPEN_EXISTING
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except OSError:
        kernel.CloseHandle(wintypes.HANDLE(handle))
        raise
    return os.fdopen(fd, "rb")


def _digest(stream):
    result = hashlib.sha256()
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        result.update(block)
    return result.digest()


def _remove_temp_dir(folder):
    if folder.parent != Path(tempfile.gettempdir()).resolve() or folder.resolve() != folder:
        raise ValueError("内核临时目录已改变，无法清理。")
    # The image or cache file can remain locked briefly after a Windows process exits.
    for attempt in range(20):
        try:
            shutil.rmtree(folder)
            return
        except FileNotFoundError:
            return
        except PermissionError:
            if attempt == 19:
                raise
            time.sleep(0.1)


class _CoreImages:
    """One immutable private image per installed core revision per GUI session."""
    def __init__(self):
        self.images = {}
        self.lock = Lock()
        self.lifetime = ExitStack()

    def get(self, source):
        with self.lock, _open_read_only(source) as installed:
            stat = os.fstat(installed.fileno())
            revision = (source, stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns)
            if revision in self.images:
                return self.images[revision]
            with ExitStack() as setup:
                folder = Path(tempfile.mkdtemp(prefix="AntiWall-runtime-")).resolve()
                setup.callback(_remove_temp_dir, folder)
                image = folder / PRIVATE_CORE_NAME
                with image.open("xb") as dest:
                    shutil.copyfileobj(installed, dest, length=1024 * 1024)
                pinned = setup.enter_context(_open_read_only(image))
                installed.seek(0)
                if _digest(installed) != _digest(pinned):
                    raise OSError("独立内核副本校验失败。")
                self.lifetime.enter_context(setup.pop_all())
            self.images[revision] = image
            return image

    def close(self):
        with self.lock:
            self.lifetime.close()
            self.images.clear()


_CORE_IMAGES = _CoreImages()
atexit.register(_CORE_IMAGES.close)


def _available_port(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        probe.bind(("127.0.0.1", port))
        return probe.getsockname()[1]


def _configuration(routes, proxy_port, control_port, token, client, interface=""):
    # Mihomo reads each local subscription itself. Prefix names *before*
    # selection so two providers can safely publish the same node name.
    providers = {
        key: {"type": "file", "path": str(path), "health-check": {"enable": False},
              "override": {"additional-prefix": key + " | "}}
        for key, path in routes.items()
    }
    group = CLIENT_NAMES.get(client, client) + " pinned exit"
    if interface:
        # Bind subscription adapters only. Never bind DIRECT, LAN exceptions,
        # TUN's local control channel, or the Windows network stack itself.
        for provider in providers.values():
            provider["override"]["interface-name"] = interface
    options = {
        "mode": "rule",
        "log-level": "silent",
        "external-controller": f"127.0.0.1:{control_port}",
        "secret": token,
        "listeners": [{"name": client + "-local", "type": "http", "listen": "127.0.0.1",
                       "port": proxy_port, "proxy": group}],
        "proxy-providers": providers,
        "proxy-groups": [{"name": group, "type": "select", "proxies": ["REJECT"], "use": list(providers)}],
        "rules": ["MATCH,REJECT"],
    }
    return json.dumps(options, ensure_ascii=False)


class _CoreJob:
    """Windows closes the private core even if the picker is forcibly stopped."""

    def __init__(self):
        class BasicLimits(ctypes.Structure):
            _fields_ = [
                ("times", ctypes.c_longlong * 2), ("flags", wintypes.DWORD),
                ("min_working_set", ctypes.c_size_t), ("max_working_set", ctypes.c_size_t),
                ("process_limit", wintypes.DWORD), ("affinity", ctypes.c_size_t),
                ("priority", wintypes.DWORD), ("scheduling", wintypes.DWORD),
            ]

        class ExtendedLimits(ctypes.Structure):
            _fields_ = [("basic", BasicLimits), ("io", ctypes.c_ulonglong * 6),
                        ("memory", ctypes.c_size_t * 4)]

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        kernel.CreateJobObjectW.restype = wintypes.HANDLE
        kernel.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        self.kernel = kernel
        self.handle = kernel.CreateJobObjectW(None, None)
        if not self.handle:
            raise ctypes.WinError(ctypes.get_last_error())
        limits = ExtendedLimits()
        limits.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not kernel.SetInformationJobObject(self.handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            error = ctypes.get_last_error()
            self.close()
            raise ctypes.WinError(error)

    def attach(self, process):
        if not self.kernel.AssignProcessToJobObject(self.handle, int(process._handle)):
            raise ctypes.WinError(ctypes.get_last_error())

    def close(self):
        if self.handle:
            self.kernel.CloseHandle(self.handle)
            self.handle = None


def _byte_count(value):
    # Missing counters cannot be treated as a reset to zero.
    return value if type(value) is int and value >= 0 else None


class DedicatedCore:
    def __init__(self, *, profiles=None, port=17897, client="antigravity"):
        if profiles is None:
            from antigravity_subscriptions import SubscriptionStore
            store = SubscriptionStore()
            profiles = store.profiles(store.load())
        self.profiles = dict(profiles)
        self._keys = {label: secrets.token_hex(12) for label in profiles}
        self._files = {}
        self._running_routes = {}
        self._preview = None
        self.traffic_sample = None
        self._process_selectors = {}
        self.core_source = core_dir() / "mihomo.exe"
        # Source checkouts can use the installed engine for development.
        if not getattr(sys, "frozen", False) and not self.core_source.is_file():
            self.core_source = Path(os.environ["ProgramFiles"]) / "Clash Verge" / "verge-mihomo.exe"
        self.port = port
        self.client = client
        self.interface = ""
        self.group_url = "/proxies/" + quote(CLIENT_NAMES.get(client, client) + " pinned exit", safe="")
        self.token = secrets.token_urlsafe(32)
        self.job = self.process = self.workdir = self.app = None

    def __enter__(self):
        if not self.core_source.is_file():
            raise RuntimeError("缺少便携内核。请把完整的 core 文件夹放在 Anti.Wall 程序旁边（需含 mihomo.exe）。")
        try:
            self.port = _available_port(self.port)
        except OSError:
            raise RuntimeError(f"专用端口 {self.port} 已在使用。请检查其他选择器或端口配置。") from None
        self.control_port = _available_port(0)
        try:
            self.workdir = Path(tempfile.mkdtemp(prefix=self.client + "-node-")).resolve()
            self._files = self._snapshots(self.profiles)
            self._running_routes = {self._keys[label]: path for label, path in self._files.items()}
            config = self._config(self._running_routes)
            try:
                image = _CORE_IMAGES.get(self.core_source)
            except OSError as exc:
                raise RuntimeError(f"无法在临时目录准备 Anti.Wall 独立内核：{exc}") from exc
            self.job = _CoreJob()
            core_env = {key: value for key, value in os.environ.items()
                        if key.upper() not in {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "SAFE_PATHS"}}
            self.process = subprocess.Popen(
                [str(image), "-d", str(self.workdir), "-f", "-"],
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env=core_env, creationflags=HIDDEN,
            )
            self.job.attach(self.process)
            with self.process.stdin as stream:
                stream.write(config.encode("utf-8"))
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                if self.process.poll() is not None:
                    raise RuntimeError("专用代理启动失败，请确认当前订阅的节点配置有效。")
                try:
                    # On Windows, connecting before listen() can wait for a TCP
                    # retransmission even when the controller is ready much earlier.
                    with socket.create_connection(("127.0.0.1", self.control_port), timeout=0.035):
                        pass
                    catalog = self._catalog(self._keys, starting=True)
                    if catalog is not None and all(catalog.values()) and self._owns_listener():
                        return self
                except (OSError, http.client.HTTPException):
                    pass
                time.sleep(0.025)
            raise RuntimeError("专用代理未能就绪，请检查订阅是否包含 Mihomo 可识别的节点，以及本机端口是否可用。")
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, exc_type, exc, tb):
        try:
            self._replace_preview(None)
        finally:
            self._close_process()

    def _close_process(self):
        if self.job:
            self.job.close()
        if self.process:
            if self.process.poll() is None:
                self.process.kill()
            self.process.wait(timeout=5)
        if self.workdir:
            _remove_temp_dir(self.workdir)

    def _owns_listener(self):
        return self._owns_port(self.port)

    def _owns_port(self, port):
        from antigravity_firewall import _system_exe
        output = subprocess.check_output([str(_system_exe("netstat.exe")), "-ano", "-p", "TCP"],
                                         creationflags=HIDDEN, timeout=5)
        return any(len(cols) == 5 and cols[1] == f"127.0.0.1:{port}".encode()
                   and cols[2] == b"0.0.0.0:0" and cols[-1] == str(self.process.pid).encode()
                   for cols in (line.split() for line in output.splitlines()))

    def _request(self, method, path, body=None, *, timeout=2, allow_missing=False):
        conn = http.client.HTTPConnection("127.0.0.1", self.control_port, timeout=timeout)
        try:
            headers = {"Authorization": "Bearer " + self.token, "Content-Type": "application/json"}
            conn.request(method, path, json.dumps(body).encode() if body is not None else None, headers)
            resp = conn.getresponse()
            data = resp.read()
            if allow_missing and resp.status == 404:
                return None
            if resp.status == 504:
                raise TimeoutError("节点测速超时。")
            if not 200 <= resp.status < 300:
                raise RuntimeError(f"专用代理接口返回 HTTP {resp.status}。")
            return json.loads(data) if data else None
        finally:
            conn.close()

    def _snapshots(self, profiles):
        # Read the provider file once. Reload and rollback use these exact bytes,
        # even if Verge refreshes its source file while this process is running.
        files = {}
        for label, source in profiles.items():
            try:
                contents = Path(source).read_bytes()
            except OSError:
                raise RuntimeError(f"无法读取订阅「{label}」的本地文件。") from None
            target = self.workdir / (hashlib.sha256(contents).hexdigest() + ".yaml")
            if not target.exists():
                try:
                    target.write_bytes(contents)
                except OSError:
                    target.unlink(missing_ok=True)
                    raise
            files[label] = target
        return files

    def _config(self, routes):
        return _configuration(routes, self.port, self.control_port, self.token, self.client, self.interface)

    def _replace_preview(self, new):
        previous, self._preview = self._preview, new
        if previous:
            previous.__exit__(None, None, None)

    def _catalog(self, keys, *, starting=False):
        by_key = {key: label for label, key in keys.items()}
        catalog = {label: [] for label in keys}
        group = self._request("GET", self.group_url, allow_missing=starting)
        if group is None:
            return None
        for full_name in group["all"]:
            key, sep, node = full_name.partition(" | ")
            if key in by_key and sep and not node.strip().startswith(NOTICE_PREFIXES):
                catalog[by_key[key]].append(node)
        return catalog

    def catalog(self):
        if self._preview is not None:
            return self._preview.catalog()
        return self._catalog(self._keys)

    def selected(self):
        key, sep, node = self._request("GET", self.group_url)["now"].partition(" | ")
        for group, provider_key in self._keys.items():
            if sep and key == provider_key:
                return group, node
        return None

    def _chain_prefix(self, row):
        return []

    def _accept_connection(self, meta):
        return (meta.get("inboundName") == self.client + "-local" and
                str(meta.get("inboundPort")) == str(self.port))

    def connection_snapshot(self):
        """Active connections on this client's listener, in selection-to-exit order."""
        self.traffic_sample = None
        payload = self._request("GET", "/connections", timeout=0.5)
        if not isinstance(payload, dict) or "connections" not in payload:
            raise ValueError("无法读取内核连接列表。")
        rows = payload["connections"]
        if rows is not None and not isinstance(rows, list):
            raise ValueError("内核返回的连接列表格式有误。")
        groups = {key: name for name, key in self._keys.items()}
        snapshots = {}
        counters = {}
        owners = {}
        for row in rows or ():
            if not isinstance(row, dict) or not isinstance(row.get("metadata"), dict):
                continue
            meta = row["metadata"]
            if (not self._accept_connection(meta) or
                    not isinstance(row.get("id"), str) or not isinstance(row.get("chains"), list)):
                continue
            chain = self._chain_prefix(row)
            provider = None
            for hop in reversed(row["chains"]):
                if not isinstance(hop, str):
                    continue
                key, sep, node = hop.partition(" | ")
                if sep and re.fullmatch(r"[0-9a-f]{24}", key):
                    # A live connection can predate a change of selected node.
                    provider = groups.get(key)
                    hop = f"{groups[key]} / {node}" if key in groups else node
                chain.append(hop)
            if chain:
                host = connection_host(meta.get("host"), meta.get("sniffHost"), meta.get("destinationIP"))
                snapshots[row["id"]] = (host, meta.get("destinationPort"), chain)
            # A domain can follow an app's node from any browser. Only
            # process matches identify an app, even if counters are absent.
            if row["chains"] and str(row.get("rule")).lower().startswith("process"):
                target = row["chains"][-1]
                if isinstance(target, str) and target in self._process_selectors:
                    owners[row["id"]] = self._process_selectors[target]
            if provider and "DIRECT" not in row["chains"] and "REJECT" not in row["chains"]:
                up, down = _byte_count(row.get("upload")), _byte_count(row.get("download"))
                if up is not None and down is not None:
                    counters[row["id"]] = [provider, up, down]
        # Kernel totals include short-lived connections and, for shared
        # listeners, direct traffic. Only known proxy chains identify a plan.
        self.traffic_sample = dict(up=_byte_count(payload.get("uploadTotal")),
                                   down=_byte_count(payload.get("downloadTotal")), connections=counters)
        if owners:
            self.traffic_sample["owners"] = owners
        return snapshots

    def delay(self, group, node):
        preview = self._preview
        if preview is not None:
            return preview.delay(group, node)
        key = self._keys.get(group)
        if key is None:
            raise ValueError("此订阅已移除。")
        # File-provider nodes are not in Mihomo's /proxies registry. This API
        # probes a single underlying adapter without touching the active selector.
        name = quote(key + " | " + node, safe="")
        query = urlencode({"url": DELAY_URL, "timeout": DELAY_TIMEOUT_MS, "expected": "204"})
        path = f"/providers/proxies/{key}/{name}/healthcheck?{query}"
        result = self._request("GET", path, timeout=DELAY_TIMEOUT_MS / 1000 + 2)
        value = result.get("delay")
        if type(value) is not int or value < 0:
            raise RuntimeError("内核未返回有效的延迟。")
        return value

    def _set_selection(self, full_name):
        if self._request("GET", self.group_url)["now"] != full_name:
            self._request("PUT", self.group_url, {"name": full_name})
        if self._request("GET", self.group_url)["now"] != full_name:
            raise RuntimeError("节点选择未生效。")

    def choose(self, group, node):
        if node not in self.catalog().get(group, ()):
            raise ValueError("该节点不在所选订阅中。")
        if self.selected() == (group, node):
            return
        target = self._keys[group] + " | " + node
        if self._preview is not None:
            routes = {self._keys[label]: path for label, path in self._files.items()}
            self._activate(routes, self._keys, target)
            self._replace_preview(None)
        else:
            self._set_selection(target)
            self._request("DELETE", "/connections")

    def checkpoint(self):
        # These maps are replaced, not mutated. Keep the core's own file
        # snapshots: an automatic update may have pruned the original cache.
        return self.profiles, self._keys, self._files, self._running_routes

    def restore_selection(self, checkpoint, choice, *, reload=False):
        profiles, keys, files, running = checkpoint
        group, node = choice
        target = keys[group] + " | " + node
        if reload or self._running_routes is not running or self._files is not files:
            routes = {keys[name]: path for name, path in files.items()}
            self._request("PUT", "/configs?force=true", {"payload": self._config(routes)}, timeout=10)
            self._replace_preview(None)
            self.profiles, self._keys, self._files, self._running_routes = profiles, keys, files, routes
        self._set_selection(target)
        # Even if the original PUT timed out it could have taken effect.
        # Close any transient connections before reporting rollback success.
        self._request("DELETE", "/connections")
        if self.selected() != choice or not self._owns_listener():
            raise RuntimeError("无法核实回滚后的节点或监听端口。")

    def _activate(self, routes, keys, desired):
        previous = self._request("GET", self.group_url)["now"]
        try:
            self._request("PUT", "/configs?force=true", {"payload": self._config(routes)}, timeout=10)
            catalog = self._catalog(keys)
            for label, nodes in catalog.items():
                if not nodes:
                    raise RuntimeError(f"订阅「{label}」中没有可用节点。")
            selected_key, sep, selected_node = desired.partition(" | ")
            by_key = {key: label for label, key in keys.items()}
            if sep and selected_node not in catalog.get(by_key.get(selected_key), ()):
                desired = "REJECT"
            self._set_selection(desired)
            old_key, _, _ = previous.partition(" | ")
            if previous != "REJECT" and (desired != previous or routes.get(old_key) != self._running_routes.get(old_key)):
                self._request("DELETE", "/connections")
        except Exception:
            self._request("PUT", "/configs?force=true", {"payload": self._config(self._running_routes)}, timeout=10)
            self._set_selection(previous)
            raise
        self._running_routes = routes

    def reload_profiles(self, profiles, rename=None):
        profiles = dict(profiles)
        files = self._snapshots(profiles)
        rename = rename or {}
        previous_name = {new: old for old, new in rename.items()}
        keys = {}
        for label in profiles:
            # A group can be renamed and its former label reused in one edit.
            old_label = previous_name.get(label)
            if old_label is None and label not in rename:
                old_label = label
            keys[label] = self._keys.get(old_label) or secrets.token_hex(12)
        if files == self._files and keys == self._keys:
            self.profiles = profiles
            return

        routes = {keys[label]: path for label, path in files.items()}
        preview = None
        if routes != self._running_routes:
            previous = self._request("GET", self.group_url)["now"]
            key, sep, _ = previous.partition(" | ")
            # Mihomo closes open tunnels on a full /configs reload. When the
            # active provider remains intact, keep it serving the fixed client
            # port and browse/test the candidate in a private temporary core.
            if sep and key in routes and routes[key] == self._running_routes.get(key):
                preview = DedicatedCore(profiles=files, port=0, client=self.client)
                preview.interface = self.interface
                preview.__enter__()
            elif sep and files:
                # Invalid edits to an active provider must leave its connection
                # intact. Provider initialisation follows config parsing.
                with DedicatedCore(profiles=files, port=0, client=self.client):
                    self._activate(routes, keys, previous)
            else:
                self._activate(routes, keys, previous)
        self._replace_preview(preview)
        self.profiles = profiles
        self._files = files
        self._keys = keys

    def launch(self, *, app_exe=None, launch_mode="chromium", name=None, protect_network=False):
        if not self.selected():
            raise RuntimeError("请先选择专用节点。")
        path = configured_app_path(self.client) if app_exe is None else app_exe
        self.app = launch_client(self.client, path, self.port, launch_mode=launch_mode, name=name,
                                 protect_network=protect_network)
