"""Find Windows desktop clients and launch them with a process-local proxy."""

import json
import os
from pathlib import Path
import subprocess


CLIENT_NAMES = {"antigravity": "Antigravity", "claude": "Claude", "codex": "Codex"}
_PACKAGES = {
    "claude": ("Claude_pzs8sxrjxfjjc", ("claude-desktop.exe",)),
    "codex": ("OpenAI.Codex_2p2nqsd0c76g0", ("chatgpt-desktop.exe", "codex-desktop.exe")),
}
_GUI_NAMES = {
    "antigravity": {"antigravity.exe"},
    "claude": {"claude.exe"},
    "codex": {"codex.exe", "chatgpt.exe"},
}
# Remember only clients launched here, across off/on cycles of their listeners.
_launched = {}

# Block speculative local lookups for service names only. The explicit HTTP
# proxy receives the hostname in CONNECT. Never map '*' or company domains.
_SERVICE_NAMES = {
    "claude": ("claude.ai", "claude.com", "claude.app", "anthropic.com",
               "claudeusercontent.com", "claudemcpcontent.com"),
    "codex": ("chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com", "oaistatsig.com",
              "cdn.openaimerge.com"),
    "antigravity": ("antigravity.google", "antigravity.google.com", "daily-cloudcode-pa.googleapis.com",
                    "cloudcode-pa.googleapis.com", "oauth2.googleapis.com", "accounts.google.com",
                    "aicode.googleapis.com", "jetski-webchannel.googleapis.com", "antigravity-unleash.goog"),
}


def _protected_args(client):
    rules = [f"MAP {prefix}{host} ~NOTFOUND" for host in _SERVICE_NAMES[client] for prefix in ("", "*.")]
    return ["--disable-quic", "--dns-prefetch-disable",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--host-resolver-rules=" + ", ".join(rules)]


class ClientStillRunning(RuntimeError):
    """An existing desktop image prevented a launch before Popen was called."""


def default_client_path(client):
    local = Path(os.environ["LOCALAPPDATA"])
    programs = local / "Programs"
    if client == "antigravity":
        return programs / "antigravity" / "Antigravity.exe"
    family, aliases = _PACKAGES[client]
    windows_apps = local / "Microsoft" / "WindowsApps"
    for alias in aliases:
        # Family-specific aliases stay stable across Store updates. Calling
        # resolve() on an AppExecLink can fail on Windows even when valid.
        for directory in (windows_apps / family, windows_apps):
            path = directory / alias
            if path.is_file():
                return path
    if client == "claude":
        install = local / "AnthropicClaude"
        versions = sorted(install.glob("app-*/claude.exe"), key=lambda p: p.stat().st_mtime, reverse=True)
        candidates = versions + [programs / "Claude" / "Claude.exe", install / "claude.exe"]
    else:
        candidates = [programs / "Codex" / "Codex.exe", local / "OpenAI" / "Codex" / "Codex.exe"]
    return next((p for p in candidates if p.is_file() and _electron_directory(p.parent)), None)


def _electron_directory(directory):
    return (directory / "resources" / "app.asar").is_file() or (directory / "resources" / "app").is_dir()


def _is_desktop_image(client, image, configured):
    path = Path(image)
    if path == configured:
        return True
    if path.name.lower() not in _GUI_NAMES.get(client, ()):
        return False
    package = _PACKAGES.get(client)
    if package:
        family = package[0]
        name, publisher = family.rsplit("_", 1)
        package_dir = path.parent.parent.name.lower()
        if path.parent.name.lower() == "app" and path.parent.parent.parent.name.lower() == "windowsapps":
            return package_dir.startswith(name.lower() + "_") and package_dir.endswith("__" + publisher.lower())
        if client == "codex" and path.name.lower() == "chatgpt.exe":
            # The separate ChatGPT desktop product may have the very same
            # image name. The Codex Store installation is identified above.
            return False
    # A CLI with the same filename (e.g. .local/bin/claude.exe or the
    # OpenAI/Codex/bin worker) does not own the desktop single-instance lock.
    return _electron_directory(path.parent)


def _desktop_running(client, configured):
    names = _GUI_NAMES.get(client, set()) | {configured.name.lower()}
    env = dict(os.environ, PICKER_PROCESS_NAMES="|".join(Path(n).stem for n in names))
    script = (
        "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); "
        "$names=$env:PICKER_PROCESS_NAMES.Split('|'); "
        "$session=[Diagnostics.Process]::GetCurrentProcess().SessionId; "
        "$paths=@(Get-Process | Where-Object { $names -contains $_.ProcessName -and "
        "$_.SessionId -eq $session } | ForEach-Object { if ($_.Path) { $_.Path } }); "
        "ConvertTo-Json -Compress -InputObject $paths"
    )
    paths = subprocess.check_output(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                                    creationflags=subprocess.CREATE_NO_WINDOW, env=env, timeout=12)
    return any(_is_desktop_image(client, p, configured) for p in json.loads(paths.decode("utf-8-sig")))


def app_running(client, configured):
    previous = _launched.get(client)
    if previous and previous[0].poll() is None:
        return True
    return _desktop_running(client, configured)


def launch_client(client, executable, port, *, launch_mode="chromium", name=None, protect_network=False):
    name = name or CLIENT_NAMES.get(client, client)
    if launch_mode not in ("env", "chromium"):
        raise ValueError("不支持的代理启动方式。")
    if executable is None or not Path(executable).is_file():
        raise RuntimeError(f"找不到 {name} 桌面程序，请在设置中选择它的 .exe 文件。")
    exe = Path(os.path.abspath(executable))
    previous = _launched.get(client)
    if previous and previous[0].poll() is None:
        if previous[1:] == (exe, port, launch_mode, protect_network):
            return previous[0]
        raise RuntimeError(f"{name} 仍在使用先前的启动配置。请保存任务并完全退出，再用新配置启动。")
    if _desktop_running(client, exe):
        raise ClientStillRunning(f"{name} 桌面端已在运行。请保存任务并完全退出（含托盘），再从这里启动以使用专用代理。")
    proxy = f"http://127.0.0.1:{port}"
    env = dict(os.environ, HTTP_PROXY=proxy, HTTPS_PROXY=proxy, ALL_PROXY=proxy,
               NO_PROXY="localhost,127.0.0.1,::1,[::1]", NODE_USE_ENV_PROXY="1")
    args = [str(exe)]
    if launch_mode == "chromium":
        args.append("--proxy-server=" + proxy)
        if protect_network and client in CLIENT_NAMES:
            args.extend(_protected_args(client))
    cwd = None if client in CLIENT_NAMES else str(exe.parent)
    process = subprocess.Popen(args, env=env, cwd=cwd)
    try:
        process.wait(timeout=0.5)
    except subprocess.TimeoutExpired:
        _launched[client] = (process, exe, port, launch_mode, protect_network)
        return process
    raise RuntimeError(f"{name} 启动进程已退出（退出码 {process.returncode}），无法确认它已使用专用代理。")
