"""Run the small WFP helper separately from the unprivileged desktop UI."""

import atexit
import base64
import ctypes
import functools
import gzip
import json
import mmap
import ntpath
import os
from pathlib import Path
from queue import Empty, Queue
import re
import secrets
import struct
import subprocess
import sys
import threading
import time


class GuardError(RuntimeError):
    def __init__(self, message, code):
        super().__init__(message)
        self.safe_code = code


def _system_exe(relative):
    buffer = ctypes.create_unicode_buffer(32768)
    length = ctypes.windll.kernel32.GetSystemDirectoryW(buffer, len(buffer))
    if not 0 < length < len(buffer):
        raise OSError("无法找到 Windows 系统目录。")
    return Path(buffer.value) / relative


@functools.lru_cache(maxsize=1)
def _user_sid():
    output = subprocess.check_output([str(_system_exe("whoami.exe")), "/user", "/fo", "csv", "/nh"],
                                     creationflags=subprocess.CREATE_NO_WINDOW, timeout=15)
    match = re.search(rb'"(S-1-\d+(?:-\d+)+)"\s*$', output)
    if not match:
        raise RuntimeError("无法确认当前 Windows 用户，已停止操作防直连规则。")
    return match[1].decode("ascii")


def _helper():
    try:
        import antigravity_guard_digest as digest
    except ImportError:
        raise RuntimeError("未找到防直连助手构建信息，请重新构建或使用完整发行版。") from None
    root = Path(sys._MEIPASS) if getattr(sys, "frozen", False) else Path(digest.__file__).resolve().parent
    image = root / "AntiWallGuard.exe"
    if not re.fullmatch(r"[0-9a-fA-F]{64}", digest.EXPECTED_SHA256) or not image.is_file():
        raise RuntimeError("缺少有效的防直连助手，请重新构建或使用完整发行版。")
    return image, digest.EXPECTED_SHA256


def _arguments(operation, client, sid, paths):
    if operation not in ("check", "set", "remove", "lock", "network") or client not in ("antigravity", "claude", "codex"):
        raise ValueError("无效的防直连操作或客户端。")
    if not re.fullmatch(r"S-1-\d+(?:-\d+)+", sid):
        raise ValueError("无效的 Windows 用户标识。")
    targets = {}
    for item in paths:
        original = str(item)
        path = ntpath.normpath(original)
        if (not re.match(r"^[A-Za-z]:\\", path) or not path.lower().endswith(".exe")
                or any(char in path[2:] for char in '\0\n\r"*?:<>|') or ".." in original.replace("/", "\\").split("\\")):
            raise ValueError("防直连规则需要本机可执行文件的完整路径。")
        targets.setdefault(path.lower(), path)
    if (operation in ("set", "lock", "network") and not targets) or (operation == "remove" and targets):
        raise ValueError("防直连操作的程序路径无效。")
    return [operation, client, sid, *targets.values()]


# A one-file PyInstaller bundle extracts its native helper into a user temp
# directory. The elevated host checks the build's pinned hash and loads those
# very same bytes in memory, so replacing that file cannot substitute code
# between verification and execution. No user-writable script is elevated.
_INVOKE = r"""
$ErrorActionPreference='Stop'
$env:PSModulePath=[IO.Path]::Combine($PSHOME,'Modules')
try {
    $bytes=[Convert]::FromBase64String('__DATA__')
    $zip=[IO.Compression.GZipStream]::new([IO.MemoryStream]::new($bytes),[IO.Compression.CompressionMode]::Decompress)
    $reader=[IO.StreamReader]::new($zip,[Text.Encoding]::UTF8)
    $req=ConvertFrom-Json -InputObject ($reader.ReadToEnd())
    $reader.Dispose()
    $image=[IO.File]::ReadAllBytes([string]$req.image)
    $sha=[Security.Cryptography.SHA256]::Create()
    try { $actual=[BitConverter]::ToString($sha.ComputeHash($image)).Replace('-','') } finally { $sha.Dispose() }
    if ($actual -ne '__DIGEST__') { exit 20 }
    $entry=[Reflection.Assembly]::Load($image).EntryPoint
    $parameters=[object[]]::new(1)
    $parameters[0]=[string[]]$req.argv
    $result=$entry.Invoke($null,$parameters)
    exit ([int]$result)
} catch { exit 21 }
"""

_ELEVATE = r"""
$ErrorActionPreference='Stop'; $env:PSModulePath=[IO.Path]::Combine($PSHOME,'Modules')
try {
    $encoded=[Console]::In.ReadToEnd(); if ($encoded -cnotmatch '^[A-Za-z0-9+/]+=*\z') {exit 21}
    $proc=Start-Process -FilePath ([IO.Path]::Combine($PSHOME,'powershell.exe')) -WorkingDirectory $PSHOME -Verb RunAs -WindowStyle Hidden -ArgumentList ('-NoLogo -NoProfile -NonInteractive -EncodedCommand '+$encoded) -PassThru -Wait
    exit $proc.ExitCode
} catch {
    for ($e=$_.Exception; $null -ne $e; $e=$e.InnerException) { if ($e.NativeErrorCode -eq 1223) {exit 22} }
    exit 23
}
"""


def _encoded_request(image, digest, argv):
    if not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
        raise ValueError("无效的防直连助手指纹。")
    data = json.dumps(dict(image=str(image), argv=argv), ensure_ascii=False).encode("utf-8")
    encoded_data = base64.b64encode(gzip.compress(data)).decode("ascii")
    script = _INVOKE.replace("__DIGEST__", digest).replace("__DATA__", encoded_data)
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    if len(encoded) > 31000:
        raise RuntimeError("需保护的程序列表超过系统命令容量，已停止配置。")
    return encoded


# AppContainer, profile and BFE changes must be visible on the very next check.
# Reuse only the unprivileged CLR host, never a previous verification result.
_CHECK_LOOP = r"""
$ErrorActionPreference='Stop'
try {
    $path=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__PATH__'))
    $sha=[Security.Cryptography.SHA256]::Create()
    $image=[IO.File]::ReadAllBytes($path)
    if ([BitConverter]::ToString($sha.ComputeHash($image)).Replace('-','') -ne '__DIGEST__') {exit 20}
    $entry=[Reflection.Assembly]::Load($image).EntryPoint
    while ($null -ne ($line=[Console]::ReadLine())) {
        $argv=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($line)).Split([char]0)
        if ($argv.Length -lt 3 -or $argv[0] -cne 'check') {exit 21}
        if ([BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($path))).Replace('-','') -ne '__DIGEST__') {exit 20}
        $parameters=[object[]]::new(1)
        $parameters[0]=[string[]]$argv
        $rc=$entry.Invoke($null,$parameters)
        [Console]::WriteLine([int]$rc)
        [Console]::Out.Flush()
    }
} catch {exit 21}
"""


class _CheckHost:
    def __init__(self, image, digest):
        if not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
            raise ValueError("无效的防直连助手指纹。")
        self.identity = (image, digest)
        path = base64.b64encode(str(image).encode("utf-8")).decode("ascii")
        script = _CHECK_LOOP.replace("__PATH__", path).replace("__DIGEST__", digest)
        encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
        shell = _system_exe("WindowsPowerShell/v1.0/powershell.exe")
        self.process = subprocess.Popen(
            [str(shell), "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            cwd=str(shell.parent), creationflags=subprocess.CREATE_NO_WINDOW)
        self.responses = Queue()
        self.reader = threading.Thread(target=self._read, name="guard-check-output", daemon=True)
        self.reader.start()

    def _read(self):
        try:
            for line in self.process.stdout:
                self.responses.put(line.strip())
        finally:
            self.responses.put(None)

    def check(self, argv):
        request = base64.b64encode("\0".join(argv).encode("utf-8")) + b"\n"
        self.process.stdin.write(request)
        self.process.stdin.flush()
        response = self.responses.get(timeout=20)
        if response is None:
            code = self.process.wait(timeout=2)
            return code if code in (20, 21) else 21
        if response not in (b"0", b"3", b"4", b"5"):
            return 21
        return int(response)

    def close(self):
        try:
            self.process.stdin.close()
        except OSError:
            pass
        try:
            self.process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.reader.join()
        self.process.stdout.close()


_check_host = None
_check_lock = threading.Lock()


def _host_for(image, digest):
    global _check_host
    if _check_host and (_check_host.identity != (image, digest) or _check_host.process.poll() is not None):
        _close_host()
    if _check_host is None:
        _check_host = _CheckHost(image, digest)
    return _check_host


def _close_host():
    global _check_host
    if _check_host is not None:
        host, _check_host = _check_host, None
        host.close()


def close_guard_checks():
    with _check_lock:
        _close_host()


atexit.register(close_guard_checks)


def warm_guard_checks():
    """Start loading trusted code on the worker; the child performs no policy checks until asked."""
    try:
        with _check_lock:
            _host_for(*_helper())
    except (OSError, RuntimeError, ValueError):
        # A real check reports any failure; optional preloading cannot prevent app startup.
        pass


def _run(operation, client, paths=(), *, elevate=False, channel=None):
    image, digest = _helper()
    argv = _arguments(operation, client, _user_sid(), paths)
    if operation in ("lock", "network"):
        if not channel or not re.fullmatch(r"[1-9][0-9]{0,9}-[1-9][0-9]{0,18}-[a-f0-9]{32}", channel):
            raise ValueError("无效的网络保护会话。")
        argv.insert(3, channel)
    if not elevate:
        if operation != "check":
            raise ValueError("修改防直连规则必须通过独立的管理员授权。")
        with _check_lock:
            try:
                return _host_for(image, digest).check(argv)
            except (Empty, OSError, subprocess.TimeoutExpired):
                # Close the precise failed host. A late response cannot be used by a later call.
                _close_host()
                return 21
    encoded = _encoded_request(image, digest, argv)
    shell = _system_exe("WindowsPowerShell/v1.0/powershell.exe")
    args = [str(shell), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", _ELEVATE]
    result = subprocess.run(args, input=encoded.encode("ascii"), cwd=str(shell.parent), stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
    return result.returncode


def _require_ok(code):
    if code == 0:
        return
    messages = {3: "Windows 防直连规则与所需配置不一致。",
                4: "无法完成防直连操作，请确认 BFE 筛选服务运行，且使用同一 Windows 账户授权。",
                5: "当前权限无法访问 Windows 筛选引擎。",
                20: "防直连助手与发行版指纹不匹配，已停止执行。",
                21: "Windows 无法加载已校验的防直连助手。",
                22: "已取消 Windows 管理员授权。", 23: "无法启动 Windows 管理员授权。"}
    raise GuardError(messages.get(code, f"Windows 防直连配置失败（代码 {code}）。"), code)


def guard_matches(client, paths):
    """Read the effective WFP filters for these paths; never claim unverifiable protection."""
    paths = tuple(paths)
    if not paths:
        return False
    code = _run("check", client, paths)
    if code in (3, 5):
        return False
    _require_ok(code)
    return True


def sync_guard(client, paths):
    """The helper installs the full desired set transactionally and checks it before returning."""
    _require_ok(_run("set", client, paths, elevate=True))


def clear_guard(client):
    """Clean this user's rules for the client even after a path change or uninstall."""
    code = _run("check", client)
    if code == 3:  # Absent. A read failure does not imply the rules were removed.
        return
    if code not in (0, 5):
        _require_ok(code)
    _require_ok(_run("remove", client, elevate=True))


class NodeLock:
    """One authenticated helper per enabled lock. Never send a configurable port.

    The 32-byte header holds request/ack, core PID, its FILETIME, heartbeat
    and optional UTF-8 path list length. The helper independently checks the
    install, SID, session, port and listener ownership again on every rotation.
    """

    _PATH_BYTES = 128 * 1024
    operation = "lock"
    label = "节点锁"

    def __init__(self, client, paths):
        from antigravity_connection_watch import _WindowsTables
        self.api = _WindowsTables()
        born = self.api.born(-1)  # GetCurrentProcess pseudo-handle
        if not born:
            raise RuntimeError("无法确认 Anti.Wall 进程身份。")
        self.client, self.paths = client, tuple(paths)
        self.channel = f"{os.getpid()}-{born}-{secrets.token_hex(16)}"
        self.shared = mmap.mmap(-1, 32 + self._PATH_BYTES, tagname="Local\\AntiWall-" + self.channel)
        self.error = None
        self.ticket = 0
        self.bound = None
        self.worker = threading.Thread(target=self._run, name=self.operation + "-" + client, daemon=True)

    def _run(self):
        try:
            _require_ok(_run(self.operation, self.client, self.paths, elevate=True, channel=self.channel))
        except Exception as exc:
            self.error = exc

    def _int(self, offset):
        return struct.unpack_from("<I", self.shared, offset)[0]

    def healthy(self):
        if not self.worker.is_alive() or self._int(4) != self.ticket:
            return False
        heartbeat = self._int(24)
        elapsed = (ctypes.windll.kernel32.GetTickCount() - heartbeat) & 0xffffffff
        return elapsed < 5000

    def refresh(self, paths, process):
        """Revalidate an update in the existing authorized helper, never elevate on a timer."""
        paths = tuple(paths)
        if not self.healthy() or not paths:
            raise RuntimeError(f"{self.label}不可用，不能自动刷新。")
        payload = "\n".join(_arguments(self.operation, self.client, _user_sid(), paths)[3:]).encode("utf-8")
        if len(payload) > self._PATH_BYTES:
            raise RuntimeError(f"更新后的程序列表过长，{self.label}未完成校验。")
        self._request(process, payload)
        self.paths = paths

    def bind(self, process):
        self._request(process, b"")

    def _request(self, process, payload):
        pid = born = 0
        if process is not None:
            pid = process.pid
            born = self.api.born(int(process._handle))
            if not born or process.poll() is not None:
                raise RuntimeError("无法确认专用内核的身份，未放行端口。")
        first = self.ticket == 0
        self.ticket += 1
        struct.pack_into("<i", self.shared, 0, 0)
        struct.pack_into("<i4xq", self.shared, 8, pid, born)
        struct.pack_into("<I", self.shared, 28, len(payload))
        if payload:
            self.shared[32:32 + len(payload)] = payload
        struct.pack_into("<i", self.shared, 0, self.ticket)
        if first:
            self.worker.start()
        deadline = time.monotonic() + (120 if first else 8)
        while self.worker.is_alive():
            if self.healthy():
                self.bound = process
                return
            if first and self._int(24):
                # The elevated helper is running. Don't wait for the full UAC
                # timeout if the reserved listener belongs to a different PID.
                deadline = min(deadline, time.monotonic() + 5)
            if time.monotonic() >= deadline:
                raise GuardError(f"{self.label}未能确认规则或授权超时，请重新校验。", 24)
            self.worker.join(0.025)
        raise self.error or RuntimeError(f"{self.label}助手已退出，请重新校验。")

    def close(self):
        if self.shared.closed:
            return
        struct.pack_into("<i", self.shared, 0, -1)
        if self.worker.is_alive():
            self.worker.join(5)
        self.shared.close()


class NetworkShield(NodeLock):
    """Same authenticated lifecycle as a node lock, without persistent rules or grants."""
    operation = "network"
    label = "DNS / UDP 保护"
