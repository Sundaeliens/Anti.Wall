"""Current user's WinINet LAN proxy. Never touches WinHTTP, VPNs or TUN."""

import ctypes as ct
from ctypes import wintypes as wt
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import sys
import threading

from antigravity_brand import APP_NAME
from antigravity_settings import atomic_write

if os.name == "nt":
    import winreg
else:
    winreg = None


class ProxyConflict(RuntimeError):
    """A different program or user has configured the LAN proxy."""


_DIRECT, _MANUAL, _PAC = 1, 2, 4
_LAN = ("<local>", "localhost", "127.*", "[::1]", "*.local", "*.lan", "home.arpa", "*.home.arpa", "10.*",
        "192.168.*", "169.254.*", *(f"172.{n}.*" for n in range(16, 32)))


@dataclass(frozen=True)
class _Settings:
    flags: int
    server: str
    bypass: str
    pac: str


def _target(port, bypass):
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("系统代理端口应在 1 到 65535 之间。")
    if isinstance(bypass, str):
        raise ValueError("请将代理例外拆分为单独的地址。")
    entries = {item.lower(): item for item in _LAN}
    for raw in bypass:
        if not isinstance(raw, str):
            raise ValueError("代理例外应为主机名或 IP 地址。")
        item = raw.strip()
        if not item:
            continue
        if (any(c in item for c in ";,/\x00\\") or any(c.isspace() for c in item)
                or not item.strip(".*?") or (item.startswith("<") and item.lower() != "<local>")):
            raise ValueError("代理例外请填写单个主机名、IP 或通配地址，例如 *.corp.example。")
        entries.setdefault(item.lower(), item)
    return _Settings(_DIRECT | _MANUAL, f"127.0.0.1:{port}", ";".join(entries.values()), "")


class _Value(ct.Union):
    _fields_ = [("number", wt.DWORD), ("string", ct.c_void_p), ("time", wt.FILETIME)]


class _Option(ct.Structure):
    _fields_ = [("option", wt.DWORD), ("value", _Value)]


class _Options(ct.Structure):
    _fields_ = [("size", wt.DWORD), ("connection", wt.LPCWSTR), ("count", wt.DWORD),
                ("error", wt.DWORD), ("options", ct.POINTER(_Option))]


class _WinInet:
    """INTERNET_OPTION_PER_CONNECTION_OPTION with a NULL (default LAN) name."""

    _PER_CONNECTION = 75
    _FLAGS, _SERVER, _BYPASS, _URL, _FLAGS_UI = 1, 2, 3, 4, 10
    _SETTINGS_CHANGED, _REFRESH = 39, 37

    def __init__(self):
        dll = ct.WinDLL("wininet", use_last_error=True)
        args = [ct.c_void_p, wt.DWORD, ct.c_void_p]
        self.query = dll.InternetQueryOptionW
        self.query.argtypes = args + [ct.POINTER(wt.DWORD)]
        self.query.restype = wt.BOOL
        self.set_option = dll.InternetSetOptionW
        self.set_option.argtypes = args + [wt.DWORD]
        self.set_option.restype = wt.BOOL
        self.free = ct.WinDLL("kernel32").GlobalFree
        self.free.argtypes = [ct.c_void_p]
        self.free.restype = ct.c_void_p

    def _options(self, flag_option):
        data = (_Option * 4)()
        for entry, option in zip(data, (flag_option, self._SERVER, self._BYPASS, self._URL)):
            entry.option = option
        return _Options(ct.sizeof(_Options), None, len(data), 0, data)

    def read(self):
        # FLAGS_UI preserves the user's Auto Detect selection even after WPAD failed.
        options = self._options(self._FLAGS_UI)
        size = wt.DWORD(options.size)
        try:
            if not self.query(None, self._PER_CONNECTION, ct.byref(options), ct.byref(size)):
                raise ct.WinError(ct.get_last_error())
            values = options.options
            fields = [ct.wstring_at(v.value.string) if v.value.string else ""
                      for v in values[1:4]]
            return _Settings(values[0].value.number, *fields)
        finally:
            for entry in options.options[1:4]:
                if entry.value.string:
                    self.free(entry.value.string)

    @staticmethod
    def _check_per_user():
        key = r"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as policy:
                enabled, _ = winreg.QueryValueEx(policy, "ProxySettingsPerUser")
        except FileNotFoundError:
            return
        if not enabled:
            raise RuntimeError("Windows 策略要求全机共享代理，无法仅为当前用户设置。")

    def write(self, settings):
        self._check_per_user()
        options = self._options(self._FLAGS)
        options.options[0].value.number = settings.flags
        buffers = [ct.create_unicode_buffer(s) for s in
                   (settings.server, settings.bypass, settings.pac)]
        for i, buffer in enumerate(buffers, 1):
            options.options[i].value.string = ct.addressof(buffer)
        if not self.set_option(None, self._PER_CONNECTION, ct.byref(options), options.size):
            raise ct.WinError(ct.get_last_error())
        for option in (self._SETTINGS_CHANGED, self._REFRESH):
            if not self.set_option(None, option, None, 0):
                raise ct.WinError(ct.get_last_error())


class _Blob(ct.Structure):
    _fields_ = [("size", wt.DWORD), ("data", ct.c_void_p)]


def _protect(data, decrypt=False):
    """A portable config must not expose another user's PAC URLs or proxy settings."""
    if os.name != "nt":  # Non-Windows tests use an injected in-memory adapter.
        return data
    crypt = ct.WinDLL("crypt32", use_last_error=True)
    call = crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
    call.argtypes = [ct.POINTER(_Blob), ct.c_void_p, ct.c_void_p, ct.c_void_p,
                     ct.c_void_p, wt.DWORD, ct.POINTER(_Blob)]
    call.restype = wt.BOOL
    buffer = ct.create_string_buffer(data)
    source = _Blob(len(data), ct.addressof(buffer))
    result = _Blob()
    if not call(ct.byref(source), None, None, None, None, 1, ct.byref(result)):
        raise ct.WinError(ct.get_last_error())
    try:
        return ct.string_at(result.data, result.size)
    finally:
        free = ct.WinDLL("kernel32").LocalFree
        free.argtypes = [ct.c_void_p]
        free.restype = ct.c_void_p
        free(result.data)


class WinProxy:
    """Keep a write-ahead backup and restore only while the full settings match."""

    def __init__(self, data_dir, adapter=None):
        self._path = Path(data_dir) / "system-proxy.restore"
        self._adapter = adapter if adapter is not None else _WinInet()
        self._lock = threading.RLock()
        self._states = None

    def _load(self):
        # Polls only need a fresh Windows read. Keep the original settings in
        # memory too, in case the portable config is moved while running.
        if self._states:
            return self._states
        try:
            data = self._path.read_bytes()
        except FileNotFoundError:
            return None
        try:
            rows = json.loads(_protect(data, decrypt=True))
            if not isinstance(rows, list) or len(rows) not in (2, 3):
                raise ValueError
            self._states = tuple(_Settings(**row) for row in rows)
            return self._states
        except (TypeError, ValueError, OSError) as exc:
            raise RuntimeError(f"无法读取当前用户的系统代理备份，请检查 {self._path}") from exc

    def _save(self, *states):
        data = json.dumps([asdict(state) for state in states]).encode("utf-8")
        atomic_write(self._path, _protect(data))
        self._states = states

    def _forget(self):
        self._path.unlink(missing_ok=True)
        self._states = None

    def owns(self):
        with self._lock:
            saved = self._load()
            return bool(saved and self._adapter.read() in saved[1:])

    def conflict(self):
        with self._lock:
            current = self._adapter.read()
            saved = self._load()
            if saved:
                return current not in saved[1:]
            return bool(current.flags & (_MANUAL | _PAC))

    def _set(self, before, after):
        if self._adapter.read() != before:
            raise ProxyConflict("系统代理刚被其他程序更改，请检查后重试。")
        self._adapter.write(after)
        if self._adapter.read() != after:
            raise RuntimeError("Windows 系统代理写入后校验不一致，请检查代理设置。")

    def enable(self, port, bypass, *, takeover=False):
        target = _target(port, bypass)
        with self._lock:
            current = self._adapter.read()
            saved = self._load()
            updating = bool(saved and current in saved[1:])
            if not updating and (saved or current.flags & (_MANUAL | _PAC)) and not takeover:
                raise ProxyConflict("系统代理已被更改或启用了代理、PAC，请确认是否接管。")
            if current == target and updating:
                return
            original = saved[0] if updating else current
            # A crash while switching ports can leave either our old or new proxy live.
            if updating:
                self._save(original, target, current)
            else:
                self._save(original, target)
            try:
                self._set(current, target)
                if updating:
                    self._save(original, target)
            except Exception as exc:
                # A failed WinINet notification can happen after a successful write.
                # Never overwrite an unrelated third-party change during rollback.
                if not isinstance(exc, ProxyConflict):
                    actual = self._adapter.read()
                    if actual == target:
                        self._set(target, current)
                if updating:
                    self._save(original, current)
                else:
                    self._forget()
                raise

    def disable(self):
        with self._lock:
            saved = self._load()
            if not saved:
                return False
            current = self._adapter.read()
            restore = current in saved[1:]
            if restore:
                self._set(current, saved[0])
            self._forget()
            return restore

    def recover(self):
        """Run after acquiring the program's single-instance mutex."""
        return self.disable()


_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def _startup_command():
    command = f'"{sys.executable}"'
    if not getattr(sys, "frozen", False):
        command += f' "{Path(__file__).resolve().with_name("antigravity_node_picker.py")}"'
    return command + " --tray"


def autostart_enabled():
    if winreg is None:
        return False
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_KEY) as key:
            value, kind = winreg.QueryValueEx(key, APP_NAME)
            return kind == winreg.REG_SZ and value == _startup_command()
    except FileNotFoundError:
        return False


def set_autostart(enabled):
    if enabled:
        command = _startup_command()
        if len(command.encode("utf-16-le")) > 520:
            raise ValueError("程序路径过长，无法创建 Windows 启动项。")
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, _RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, command)
    elif autostart_enabled():
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, APP_NAME)
