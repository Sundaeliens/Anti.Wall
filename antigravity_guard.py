"""Per-client intent lives beside the EXE. Windows owns the persistent blocking rules."""

from pathlib import Path

from antigravity_clients import CLIENT_NAMES
from antigravity_firewall import clear_guard, guard_matches, sync_guard
from antigravity_guard_targets import guard_targets
from antigravity_settings import atomic_write, configured_app_path


class ClientProtection:
    def __init__(self, data_dir, journal):
        self.directory = Path(data_dir) / "protection"
        self.journal = journal
        self.status = {}

    def marker(self, client):
        if client not in CLIENT_NAMES:
            raise ValueError("未知客户端。")
        return self.directory / (client + ".enabled")

    def requested(self, client):
        try:
            self.marker(client).stat()
        except FileNotFoundError:
            return False
        return True

    def states(self):
        return {client: self.status.get(client) or ("已请求，待校验" if self.requested(client) else "本副本未设置")
                for client in CLIENT_NAMES}

    def failed(self, client, message, exc):
        self.status[client] = message
        code = getattr(exc, "safe_code", None)
        detail = type(exc).__name__ if code is None else f"{exc}（代码 {code}）"
        self.journal.event(client, message, detail=detail)

    def enable(self, client):
        # Persist intent first. A failed install or cancelled UAC prompt must never
        # make the next launch silently fall back to an unprotected connection.
        marker = self.marker(client)
        if not self.requested(client):
            atomic_write(marker, b"1\n")
        return self.ensure(client)

    def ensure(self, client):
        if not self.requested(client):
            return
        try:
            paths = guard_targets(client, configured_app_path(client))
            if not paths:
                raise RuntimeError("未识别到可保护的客户端程序。")
            if not guard_matches(client, paths):
                sync_guard(client, paths)
        except Exception as exc:
            self.failed(client, "防直连校验失败", exc)
            raise
        self.status[client] = f"上次校验 {len(paths)} 个程序"
        names = "、".join(sorted({path.name for path in paths}))
        self.journal.event(client, "防直连规则已校验", detail=f"程序数={len(paths)}；{names}")

    def disable(self, client):
        # Removal works even after an update/uninstall or loss of the marker.
        marker = self.marker(client)
        try:
            clear_guard(client)
            marker.unlink(missing_ok=True)
        except Exception as exc:
            self.failed(client, "防直连解除未完成", exc)
            raise
        self.status[client] = "已解除"
        self.journal.event(client, "防直连已解除")
