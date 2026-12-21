"""Portable picker settings and the user's Antigravity installation path."""

import ctypes
import json
import os
from pathlib import Path
import re
import sys
import tempfile


def config_dir():
    program = Path(sys.executable) if getattr(sys, "frozen", False) else Path(__file__)
    return program.resolve().parent / "config"


def default_app_path(client="antigravity"):
    from antigravity_clients import default_client_path
    return default_client_path(client)


def atomic_write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    stream = tempfile.NamedTemporaryFile(dir=path.parent, prefix=".new-", delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if os.name == "nt" and path.exists():
            # Keep the previous file's Windows DACL when replacing it.
            previous = temporary.with_suffix(".previous")
            replace = ctypes.WinDLL("kernel32", use_last_error=True).ReplaceFileW
            replace.argtypes = [ctypes.c_wchar_p] * 3 + [ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p]
            if not replace(str(path), str(temporary), str(previous), 0, None, None):
                error = ctypes.get_last_error()
                if not path.exists() and previous.exists():
                    os.replace(previous, path)
                raise ctypes.WinError(error)
            try:
                previous.unlink(missing_ok=True)
            except OSError:
                pass
        else:
            os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def initialize_config():
    directory = config_dir()
    settings = directory / "settings.json"
    subscriptions = directory / "subscriptions.json"
    legacy = Path(os.environ["LOCALAPPDATA"]) / "AntigravityNodePicker"
    old_subscriptions = legacy / "subscriptions.json"
    # Import only an explicitly saved subscription list on the first upgrade.
    # A remembered node alone is not evidence that a subscription was added.
    if not subscriptions.exists():
        data = b"[]\n"
        if not settings.exists() and legacy != directory and old_subscriptions.is_file():
            data = old_subscriptions.read_bytes()
            try:
                rows = json.loads(data)
                if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
                    raise ValueError
            except (ValueError, UnicodeError):
                raise ValueError(f"旧订阅列表无法读取，请检查 {old_subscriptions}") from None
            for row in rows:
                digest = row.get("cache")
                if isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest):
                    filename = digest + ".yaml"
                    source = legacy / "providers" / filename
                    cached = directory / "providers" / filename
                    if source.is_file() and not cached.exists():
                        atomic_write(cached, source.read_bytes())
            old_choice = legacy / "selected.json"
            choice = directory / "selected.json"
            if rows and old_choice.is_file() and not choice.exists():
                atomic_write(choice, old_choice.read_bytes())
        # Publish the manifest only after its local dependencies have been copied.
        atomic_write(subscriptions, data)
    if not settings.exists():
        atomic_write(settings, b'{\n  "antigravity_path": ""\n}\n')
    (directory / "providers").mkdir(exist_ok=True)


def _settings():
    path = config_dir() / "settings.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return {}
    except (ValueError, UnicodeError):
        raise ValueError(f"设置文件无法读取，请检查 {path}") from None
    if not isinstance(data, dict):
        raise ValueError(f"设置文件格式错误，请检查 {path}")
    return data


def executable_path(value, base):
    if not isinstance(value, str):
        raise ValueError("程序路径必须是文本。")
    expanded = os.path.expandvars(value.strip().strip('"'))
    candidate = Path(expanded).expanduser()
    if candidate.suffix.lower() != ".exe" or (candidate.anchor and not candidate.is_absolute()):
        raise ValueError("请选择客户端的 .exe 文件，或填写相对于选择器的程序路径。")
    if not candidate.is_absolute():
        candidate = base / candidate
    # Windows package execution aliases can be launched, but resolving their
    # special reparse points can fail with WinError 1920.
    return Path(os.path.abspath(candidate))


def _app_path(value, client):
    if isinstance(value, str) and not value.strip():
        return default_app_path(client)
    return executable_path(value, config_dir().parent)


def stored_app_paths():
    from antigravity_clients import CLIENT_NAMES
    settings = _settings()
    return {client: settings.get(client + "_path", "") for client in CLIENT_NAMES}


def configured_app_path(client="antigravity"):
    value = stored_app_paths()[client]
    path = _app_path(value, client)
    if value.strip():
        from antigravity_guard_targets import current_entry
        return current_entry(client, path)
    return path


def save_app_paths(values):
    from antigravity_clients import CLIENT_NAMES
    updates = {}
    for client, value in values.items():
        name = CLIENT_NAMES[client]
        stored = value.strip().strip('"')
        if stored:
            candidate = _app_path(stored, client)
            if not candidate.is_file():
                raise ValueError(f"找不到 {name} 的程序，请重新选择 .exe 文件。")
            if Path(stored).is_absolute():
                try:
                    stored = str(candidate.relative_to(config_dir().parent))
                except ValueError:
                    pass
        updates[client + "_path"] = stored
    path = config_dir() / "settings.json"
    try:
        settings = _settings()
    except ValueError:
        # An explicit Save can repair a hand-edited JSON file. Keep its original bytes.
        old_data = path.read_bytes()
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix="settings-", suffix=".bak", delete=False) as backup:
            backup.write(old_data)
        settings = {}
    settings.update(updates)
    data = json.dumps(settings, ensure_ascii=False, indent=2) + "\n"
    atomic_write(path, data.encode("utf-8"))
