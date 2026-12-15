"""Resolve the installed program paths covered by the optional Windows network guard."""

import json
import os
from pathlib import Path
import re
import subprocess
import xml.etree.ElementTree as ET

from antigravity_clients import CLIENT_NAMES, _PACKAGES, _electron_directory


# Shared by the packaged runtime and its per-user, versioned copies.
_CUA_FILES = (
    "node.exe", "node_repl.exe",
    "node_modules/@oai/cua/bin/windows/codex-computer-use.exe",
    "node_modules/@oai/cua/bin/windows/x64/codex-computer-use.exe",
    "node_modules/@oai/sky/bin/windows/codex-computer-use.exe",
    "node_modules/@oai/sky/bin/windows/swift/x64/codex-computer-use-swift.exe",
)
_AG_SERVER = "resources/bin/language_server.exe"

# These paths are relative to a verified desktop installation. Never match an
# executable by basename across the system (Rider also installs a codex.exe).
_HELPERS = {
    "antigravity": (_AG_SERVER, "resources/bin/agy-desktop-helper.exe"),
    "claude": (
        "resources/claude-ssh-broker.exe", "resources/claude-ssh-proxy.exe",
        "resources/cowork-svc.exe", "resources/chrome-native-host.exe",
        "resources/app.asar.unpacked/resources/github-mcp/github-mcp-server.exe",
    ),
    "codex": (
        "Codex.exe", "resources/codex.exe", "resources/codex-command-runner.exe",
        "resources/codex-code-mode-host.exe", "chrome_proxy.exe",
        *("resources/cua_node/bin/" + name for name in _CUA_FILES),
        "resources/plugins/openai-bundled/plugins/chrome/extension-host/windows/x64/extension-host.exe",
    ),
}
_CODEX_BIN = ("codex.exe", "codex-command-runner.exe", "codex-code-mode-host.exe")


def _package_main(client, alias=None):
    family, aliases = _PACKAGES[client]
    name = family.rsplit("_", 1)[0]
    # Get-AppxPackage runs as the interactive user, even for WindowsApps on
    # another volume. Never search for the highest version across other users.
    command = (
        "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); "
        f"$p=@(Get-AppxPackage -Name '{name}' | Where-Object {{ "
        f"$_.PackageFamilyName -eq '{family}' -and !$_.IsResourcePackage -and !$_.IsFramework }}); "
        "if($p.Count -ne 1){exit 1}; ConvertTo-Json -Compress -InputObject $p[0].InstallLocation"
    )
    shell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    try:
        output = subprocess.check_output([str(shell), "-NoProfile", "-NonInteractive", "-Command", command],
                                         stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW,
                                         timeout=15)
        location = Path(json.loads(output.decode("utf-8-sig")))
        if not location.is_absolute():
            raise ValueError
        manifest = ET.parse(location / "AppxManifest.xml")
        for app in manifest.findall(".//{*}Application"):
            for ext in app.findall("./{*}Extensions/{*}Extension"):
                if ext.get("Category") != "windows.appExecutionAlias":
                    continue
                names = {el.get("Alias", "").lower() for el in ext.findall(".//{*}ExecutionAlias")}
                if not names.intersection((alias,) if alias else aliases):
                    continue
                rel = Path(ext.get("Executable") or app.get("Executable", ""))
                valid_names = ("claude.exe",) if client == "claude" else ("chatgpt.exe", "codex.exe")
                if rel.parent == Path("app") and rel.name.lower() in valid_names:
                    return location / rel
        raise ValueError
    except (subprocess.SubprocessError, OSError, ValueError, TypeError, ET.ParseError):
        raise ValueError(f"无法确认当前用户已注册的 {CLIENT_NAMES[client]} 桌面包及其实际入口。") from None


def _standalone_root(client, main, local):
    if main.name.lower() != client + ".exe":
        return False
    root = main.parent
    # Custom install folders are accepted only with product-specific naming
    # and an Electron install marker checked by the caller.
    if root != Path(root.anchor) and root.name.lower() == client:
        return True
    return (client == "claude" and
            (root == local / "AnthropicClaude" or
             (root.parent == local / "AnthropicClaude" and
              re.fullmatch(r"app-\d+(?:\.\d+){1,3}(?:[-+][\w.-]+)?", root.name, re.I))))


def _existing(path, directory=False):
    # A junction or symbolic link could point to a shared system binary. Do
    # not protect its target. Missing optional components are routine.
    try:
        actual = path.resolve(strict=True)
    except (FileNotFoundError, NotADirectoryError):
        return False
    if actual != path:
        raise ValueError(f"防直连无法确认重定向的程序路径：{path.name}。")
    return actual.is_dir() if directory else actual.is_file()


def _children(path, name_pattern):
    if _existing(path, directory=True):
        for child in sorted(path.iterdir()):
            if re.fullmatch(name_pattern, child.name, re.I) and _existing(child, directory=True):
                yield child


def _cached_helpers(client, local):
    if client == "codex":
        for version in _children(local / "OpenAI/Codex/bin", r"[0-9a-f]{16}"):
            for name in _CODEX_BIN:
                yield version / name
        for version in _children(local / "OpenAI/Codex/runtimes/cua_node", r"[0-9a-f]{16}"):
            for name in _CUA_FILES:
                yield version / "bin" / name
    elif client == "claude":
        family = _PACKAGES["claude"][0]
        roots = [local / "Packages" / family / "LocalCache/Roaming/Claude/claude-code"]
        if os.environ.get("APPDATA"):
            roots.append(Path(os.environ["APPDATA"]).resolve() / "Claude/claude-code")
        for root in roots:
            for version in _children(root, r"\d+(?:\.\d+){2}(?:[-+][\w.-]+)?"):
                for build in _children(version, r"[0-9a-f]{12,64}"):
                    yield build / "claude.exe"


def guard_targets(client, configured_path):
    """Return known real desktop and private worker images; reject unknown entry points."""
    if client not in CLIENT_NAMES or not configured_path:
        raise ValueError("请选择已安装的客户端，再开启防直连。")
    supplied = Path(configured_path)
    if not supplied.is_absolute() or supplied.anchor.startswith("\\\\") or ".." in supplied.parts:
        raise ValueError("防直连需要本机客户端的绝对安装路径。")
    local = Path(os.environ["LOCALAPPDATA"]).resolve(strict=True)
    main = supplied
    if client in _PACKAGES:
        family, aliases = _PACKAGES[client]
        alias_root = local / "Microsoft/WindowsApps"
        if supplied.parent in (alias_root, alias_root / family) and supplied.name.lower() in aliases:
            if not supplied.is_file():
                raise ValueError("所选 Windows 桌面程序别名已失效。")
            main = _package_main(client, supplied.name.lower())
        elif supplied.parent.parent.parent.name.lower() == "windowsapps":
            if supplied != _package_main(client):
                raise ValueError("请选择当前用户已注册的客户端桌面入口。")
        elif not _standalone_root(client, main, local):
            raise ValueError("无法确认此客户端的安装目录；防直连只支持已识别的桌面程序。")
    elif not _standalone_root(client, main, local):
        raise ValueError("无法确认 Antigravity 安装目录及语言服务。")
    if not _existing(main) or not _electron_directory(main.parent):
        raise ValueError(f"缺少可确认的 {CLIENT_NAMES[client]} 桌面安装或主程序。")
    return (main, *installed_helpers(client, main))


def installed_helpers(client, main):
    """Recheck a previously verified installation without invoking AppX on every poll."""
    local = Path(os.environ["LOCALAPPDATA"]).resolve(strict=True)
    files = {}
    for rel in _HELPERS[client]:
        helper = main.parent / rel
        if _existing(helper):
            if helper != main:
                files[helper] = None
        elif client == "antigravity" and rel == _AG_SERVER:
            raise ValueError("未找到 Antigravity 专用语言服务，无法启用防直连。")
    for helper in _cached_helpers(client, local):
        if _existing(helper):
            files[helper] = None
    if client == "codex" and not any(p.name.lower() == "codex.exe" and p.parent != main.parent for p in files):
        raise ValueError("未找到 Codex 专用后台程序，无法启用防直连。")
    return tuple(files)
