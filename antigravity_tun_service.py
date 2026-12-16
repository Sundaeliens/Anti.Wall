"""User-side controls for the optional Windows TUN service.

Only explicit installation actions request elevation. Ordinary TUN sessions
authenticate the local pipe against the PID returned by the Windows SCM.
"""

import _winapi
import ctypes as ct
from ctypes import wintypes as w
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import time

from antigravity_brand import APP_VERSION
from antigravity_node_core import _digest, _open_read_only
from antigravity_settings import atomic_write, config_dir


_NAME = "AntiWallTunService"
_PIPE = r"\\.\pipe\AntiWall.TunService.v1"
_EXE = "AntiWallService.exe"
_ACTIONS = ("install", "repair", "uninstall")
_ERRORS = {
    10: "Windows 未授予管理员权限。",
    11: "无法识别发起操作的 Anti.Wall 用户或主程序。",
    12: "遇到同名服务、安装目录冲突或不安全目录，未覆盖其他程序。",
    13: "安装文件缺失或校验失败，请使用本版完整安装包中的 core。",
    14: "无法注册或移除 Windows 服务，请检查系统服务权限。",
    15: "等待服务停止超时，请关闭正在运行的 TUN 后刷新。",
    16: "服务未能按时启动，请刷新状态并检查服务安装。",
    17: "无法更新受保护的安装目录，请检查磁盘空间和目录权限。",
    18: "服务更新未完成，原版本未完全恢复，请检查后重新修复。",
    19: "服务状态已更改，部分旧文件仍被占用。请刷新状态。",
    20: "另一个安装操作仍在进行，请稍后刷新。",
}


def enabled():
    try:
        pref = json.loads((config_dir() / "tun-mode.json").read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return False
    except (ValueError, UnicodeError):
        raise ValueError("无法读取 tun-mode.json，请重新选择 TUN 启动方式。") from None
    if pref not in ("portable", "service"):
        raise ValueError("TUN 启动方式无效，请重新选择。")
    return pref == "service"


def _save_mode(value):
    atomic_write(config_dir() / "tun-mode.json", b'"service"\n' if value else b'"portable"\n')


def _function(dll, name, result, *args):
    func = getattr(dll, name)
    func.restype, func.argtypes = result, args
    return func


def _service_pid():
    """None means absent. Zero means installed but not running."""
    api = ct.WinDLL("advapi32", use_last_error=True)
    close = _function(api, "CloseServiceHandle", w.BOOL, w.HANDLE)
    scm = _function(api, "OpenSCManagerW", w.HANDLE, w.LPCWSTR, w.LPCWSTR, w.DWORD)(None, None, 1)
    if not scm:
        raise ct.WinError(ct.get_last_error())
    try:
        handle = _function(api, "OpenServiceW", w.HANDLE, w.HANDLE, w.LPCWSTR, w.DWORD)(scm, _NAME, 4)
        if not handle:
            error = ct.get_last_error()
            if error == 1060:
                return None
            raise ct.WinError(error)
        try:
            query = _function(api, "QueryServiceStatusEx", w.BOOL, w.HANDLE, w.DWORD, w.LPVOID,
                              w.DWORD, ct.POINTER(w.DWORD))
            data, size = (w.DWORD * 9)(), w.DWORD()
            if not query(handle, 0, data, ct.sizeof(data), ct.byref(size)):
                raise ct.WinError(ct.get_last_error())
            return data[7] if data[1] == 4 and data[0] == 0x10 else 0
        finally:
            close(handle)
    finally:
        close(scm)


def _installed_file():
    folder = ct.create_unicode_buffer(260)
    if ct.windll.shell32.SHGetFolderPathW(None, 0x26, None, 0, folder):
        raise OSError("无法确定 Program Files 目录。")
    return Path(folder.value) / "AntiWall.TunService" / _EXE


def _version(path):
    api = ct.WinDLL("version", use_last_error=True)
    size = api.GetFileVersionInfoSizeW(str(path), None)
    if not 0 < size < 1024 * 1024:
        return ""
    buf = ct.create_string_buffer(size)
    data, count = ct.POINTER(w.DWORD)(), w.UINT()
    if (api.GetFileVersionInfoW(str(path), 0, size, buf)
            and api.VerQueryValueW(buf, "\\", ct.byref(data), ct.byref(count)) and count.value >= 16):
        return f"{data[2] >> 16}.{data[2] & 65535}.{data[3] >> 16}"
    return ""


def _pipe_pid(handle):
    pid = w.ULONG()
    query = _function(ct.WinDLL("kernel32", use_last_error=True), "GetNamedPipeServerProcessId",
                      w.BOOL, w.HANDLE, ct.POINTER(w.ULONG))
    if not query(handle, ct.byref(pid)):
        raise ct.WinError(ct.get_last_error())
    return pid.value


def _transfer(handle, data=None):
    if data is None:
        ov, _ = _winapi.ReadFile(handle, 1, overlapped=True)
    else:
        ov, _ = _winapi.WriteFile(handle, data, overlapped=True)
    if _winapi.WaitForSingleObject(ov.event, 5500) != _winapi.WAIT_OBJECT_0:
        ov.cancel()
        ov.GetOverlappedResult(True)
        raise TimeoutError("等待 TUN 服务响应超时。")
    count, error = ov.GetOverlappedResult(True)
    if error or count != (1 if data is None else len(data)):
        raise OSError("TUN 服务通信中断。")
    if data is None:
        return ov.getbuffer()[0]


def _request(pid, port=0, token=bytes(32)):
    # No FILE_CREATE_PIPE_INSTANCE. Limit server impersonation to identification.
    deadline = time.monotonic() + 3
    while True:
        try:
            handle = _winapi.CreateFile(_PIPE, 0x100003, 0, 0, _winapi.OPEN_EXISTING,
                                         _winapi.FILE_FLAG_OVERLAPPED | 0x110000, 0)
            break
        except OSError as exc:
            if exc.winerror not in (2, 231) or time.monotonic() >= deadline:
                raise
            time.sleep(.05)
    try:
        if not pid or _pipe_pid(handle) != pid or _service_pid() != pid:
            raise RuntimeError("TUN 服务身份校验失败，请在设置中修复服务。")
        _transfer(handle, struct.pack("!4sH32s", b"AW11", port, token))
        result = _transfer(handle)
        _transfer(handle, b"\x01")
    finally:
        _winapi.CloseHandle(handle)
    if result:
        raise RuntimeError({
            1: "已有 TUN 会话，请先关闭后再试。",
            2: "当前 Windows 用户没有获得服务授权。",
            3: "服务协议不匹配，请在设置中修复服务。",
        }.get(result, "服务无法启动受保护的 TUN 助手，请修复服务。"))


def _probe(port=0, token=bytes(32)):
    pid = _service_pid()
    if pid is None:
        if (_installed_file().parent / "install.id").is_file():
            return True, False, "", "服务注册缺失，请修复或卸载"
        return False, False, "", "尚未安装服务"
    path = _installed_file()
    version = _version(path)
    if not pid:
        return True, False, version, "服务已停止，请修复服务"
    if version != APP_VERSION or not getattr(sys, "frozen", False):
        return True, False, version, "服务版本与主程序不匹配，请修复服务"
    from antigravity_service_digest import SERVICE_SHA256
    with _open_read_only(path) as image:
        if _digest(image).hex() != SERVICE_SHA256:
            return True, False, version, "服务文件与当前版本不符，请修复服务"
    try:
        _request(pid, port, token)
    except PermissionError:
        return True, False, version, "服务由另一账户安装，当前用户未获授权"
    return True, True, version, "服务已就绪"


def status():
    try:
        installed, ready, version, message = _probe()
    except (OSError, RuntimeError) as exc:
        installed, ready, version = True, False, ""
        message = str(exc) if isinstance(exc, RuntimeError) else "无法连接服务，请刷新或修复服务"
    try:
        mode = enabled()
    except (ValueError, OSError):
        mode = False
        message = "启动方式读取失败，请重新选择"
    return dict(installed=installed, ready=ready, version=version, message=message, enabled=mode)


def select(value):
    state = status()
    if value and not state["ready"]:
        raise RuntimeError(state["message"])
    _save_mode(value)
    return dict(state, enabled=value)


def launch(port, ticket):
    try:
        _, ready, _, message = _probe(port, bytes.fromhex(ticket))
    except OSError as exc:
        raise RuntimeError("无法连接 TUN 服务，请到「设置」修复或切换便携模式。") from exc
    if not ready:
        raise RuntimeError(f"{message}。请到「设置」检查服务或切换便携模式。")


class _Execute(ct.Structure):
    _fields_ = [
        ("size", w.DWORD), ("mask", w.ULONG), ("hwnd", w.HWND), ("verb", w.LPCWSTR),
        ("file", w.LPCWSTR), ("params", w.LPCWSTR), ("directory", w.LPCWSTR), ("show", ct.c_int),
        ("hInstApp", w.HANDLE), ("idList", w.LPVOID), ("klass", w.LPCWSTR), ("key", w.HKEY),
        ("hotkey", w.DWORD), ("icon", w.HANDLE), ("process", w.HANDLE),
    ]


def _elevate(action):
    if not getattr(sys, "frozen", False):
        raise RuntimeError("请使用打包版 Anti.Wall 管理服务。")
    args = subprocess.list2cmdline(["--tun-service-setup", action, str(os.getpid())])
    info = _Execute(size=ct.sizeof(_Execute), mask=0x40 | 0x100 | 0x400, verb="runas",
                    file=sys.executable, params=args, directory=str(Path(sys.executable).parent), show=0)
    shell = ct.WinDLL("shell32", use_last_error=True)
    execute = _function(shell, "ShellExecuteExW", w.BOOL, ct.POINTER(_Execute))
    with _open_read_only(Path(sys.executable)):
        if not execute(ct.byref(info)) or not info.process:
            if ct.get_last_error() == 1223:
                raise RuntimeError("已取消管理员授权。")
            raise RuntimeError("无法启动服务安装程序，请检查 Windows 管理员权限。")
        try:
            if _winapi.WaitForSingleObject(info.process, 120000) != _winapi.WAIT_OBJECT_0:
                raise RuntimeError("等待安装程序超时，请稍后刷新服务状态。")
            return _winapi.GetExitCodeProcess(info.process)
        finally:
            _winapi.CloseHandle(info.process)


def setup_main(action, pid):
    if (action not in _ACTIONS or not pid.isdecimal() or not getattr(sys, "frozen", False)
            or not ct.windll.shell32.IsUserAnAdmin()):
        return 10
    from antigravity_service_digest import SERVICE_SHA256
    binary = Path(sys._MEIPASS) / _EXE
    try:
        with _open_read_only(binary) as image:
            if _digest(image).hex() != SERVICE_SHA256:
                return 13
            return subprocess.run([str(binary), action, pid], cwd=binary.parent,
                                  creationflags=subprocess.CREATE_NO_WINDOW, timeout=105).returncode
    except (OSError, subprocess.SubprocessError):
        return 17


def manage(action):
    if action not in _ACTIONS:
        raise ValueError("未知服务操作。")
    code = _elevate(action)
    if code == 19:
        state = select(action != "uninstall")
        return dict(state, message="已完成操作，部分旧文件仍被占用。")
    if code:
        raise RuntimeError(_ERRORS.get(code, f"服务管理失败（错误码 {code}）。"))
    return select(action != "uninstall")
