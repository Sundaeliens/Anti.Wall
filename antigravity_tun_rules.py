"""Build TUN process matches from verified application images, never basenames."""

import os
from pathlib import Path, PureWindowsPath
import re

from antigravity_clients import CLIENT_NAMES, _PACKAGES
from antigravity_guard_targets import guard_targets


_SHARED = {
    "svchost.exe", "explorer.exe", "services.exe", "dllhost.exe", "rundll32.exe",
    "taskhostw.exe", "runtimebroker.exe", "conhost.exe", "cmd.exe", "powershell.exe",
    "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "msiexec.exe",
    "antiwall.core.exe", "mihomo.exe", "verge-mihomo.exe", "verge-mihomo-alpha.exe",
}


def _checked_path(raw):
    path = PureWindowsPath(raw)
    if (not path.is_absolute() or not re.fullmatch(r"[a-zA-Z]:", path.drive)
            or ".." in path.parts or path.suffix.lower() != ".exe"
            or re.search(r'[\x00-\x1f:*?"<>|]', str(path)[2:])):
        raise ValueError("TUN 进程规则仅支持本机 .exe 绝对路径。")
    windows = PureWindowsPath(os.environ.get("SystemRoot", r"C:\Windows"))
    if path.is_relative_to(windows) or path.name.lower() in _SHARED:
        raise ValueError(f"TUN 不支持将系统共享程序或代理内核 {path.name} 绑定到应用节点。")
    return path


def collect_process_paths(routes):
    """Snapshot only enabled apps. Resolve Store aliases as the interactive user."""
    mapping = {}
    for client, state in routes.states().items():
        if not state["enabled"]:
            continue
        try:
            main = routes.app_path(client)
            if not main:
                raise ValueError("未找到安装路径。")
            _checked_path(main)
            if client in CLIENT_NAMES:
                files = guard_targets(client, main)
            else:
                # Do not follow aliases or junctions to a system-wide executable.
                exe = Path(main)
                if not exe.is_file() or exe.resolve(strict=True) != exe:
                    raise ValueError("请指定真实的本机 .exe 路径。")
                files = [exe]
            mapping[client] = [str(_checked_path(file)) for file in files]
        except (OSError, ValueError, RuntimeError) as exc:
            name = CLIENT_NAMES.get(client, "自定义应用")
            raise ValueError(f"无法为 {name} 配置 TUN 进程匹配。{exc}") from exc
    return mapping


def _literal(value):
    # Mihomo splits directives at every comma, including those within a regex.
    return re.escape(value).replace(",", r"\x2c")


def _pattern(client, path):
    """Only vary known package version/hash components, retaining the exact root and worker."""
    parts = path.parts
    folded = [s.lower() for s in parts]
    pattern = [_literal(s) for s in parts]
    versioned = False
    if client in _PACKAGES and "windowsapps" in folded:
        name, publisher = _PACKAGES[client][0].rsplit("_", 1)
        index = folded.index("windowsapps") + 1
        package = re.fullmatch(re.escape(name) + r"_[0-9.]+_([a-z0-9]+)__" + re.escape(publisher),
                               parts[index], re.I)
        if package and folded[index + 1] == "app":
            pattern[index] = (_literal(name) + r"_[0-9]+(?:\.[0-9]+)*_" +
                              _literal(package[1]) + "__" + _literal(publisher))
            versioned = True
    if (client == "codex" and folded[-5:-2] == ["openai", "codex", "bin"]
            and re.fullmatch(r"[0-9a-f]{16}", folded[-2])):
        pattern[-2] = "[0-9a-f]{16}"
        versioned = True
    if client == "claude":
        if (folded[-5:-3] == ["claude", "claude-code"]
                and re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][\w.-]+)?", folded[-3])
                and re.fullmatch(r"[0-9a-f]{12,64}", folded[-2])):
            pattern[-3] = r"\d+\.\d+\.\d+(?:[-+][\w.-]+)?"
            pattern[-2] = r"[0-9a-f]{12}[0-9a-f]*"
            versioned = True
        if "anthropicclaude" in folded:
            index = folded.index("anthropicclaude") + 1
            if re.fullmatch(r"app-\d+(?:\.\d+){1,3}(?:[-+][\w.-]+)?", folded[index]):
                pattern[index] = r"app-\d+\.\d+(?:\.\d+)?(?:\.\d+)?(?:[-+][\w.-]+)?"
                versioned = True
    if versioned or "," in str(path):
        return "(?i)^" + pattern[0] + r"\\".join(pattern[1:]) + "$"
    return None


def process_rules(mapping, select):
    """Generate ordered rules; ambiguous mappings must never silently pick the first app."""
    owners, expressions, result = {}, {}, []
    for client, files in mapping.items():
        if not files:
            raise ValueError("已启用的应用缺少 TUN 进程路径。")
        target = select(client, "REJECT")
        if not target or re.search(r"[,\x00-\x1f]", target):
            raise ValueError("无效的 TUN 应用代理组。")
        for raw in files:
            path = _checked_path(raw)
            if path in owners:
                if owners[path] != client:
                    raise ValueError(f"多个应用同时指定了 {path.name}，请检查应用路径。")
                continue
            owners[path] = client
            regex = _pattern(client, path)
            if regex:
                if regex.lower() in expressions:
                    if expressions[regex.lower()][0] != client:
                        raise ValueError("多个应用同时指定了相同版本的进程路径。")
                    continue
                expressions[regex.lower()] = client, regex
                result.append(f"PROCESS-PATH-REGEX,{regex},{target}")
            else:
                result.append(f"PROCESS-PATH,{path},{target}")
    for client, regex in expressions.values():
        matches = re.compile(regex).fullmatch
        if any(owner != client and matches(str(path)) for path, owner in owners.items()):
            raise ValueError("自定义应用路径与另一应用的版本匹配范围重叠。")
    return result
