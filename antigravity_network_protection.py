"""Opt-in, per-client DNS and UDP blocking. Never edit system DNS, TUN or the persistent guard."""

from pathlib import Path
from time import monotonic

from antigravity_clients import CLIENT_NAMES
from antigravity_firewall import NetworkShield
from antigravity_guard_targets import guard_targets, installed_helpers, package_changed, same_install
from antigravity_settings import atomic_write, configured_app_path


class NetworkProtection:
    def __init__(self, data_dir, journal):
        self.directory = Path(data_dir) / "protection"
        self.journal = journal
        self.sessions = {}
        self.next_check = {}
        self.errors = {}
        self.enabled = {key for key in CLIENT_NAMES if self._path(key).is_file()}

    def _path(self, client):
        if client not in CLIENT_NAMES:
            raise ValueError("仅内置应用支持 DNS / UDP 保护。")
        return self.directory / (client + ".network")

    def states(self):
        return {client: dict(enabled=client in self.enabled,
                             active=client in self.sessions and self.sessions[client].healthy()
                             and client not in self.errors,
                             error=self.errors.get(client, ""))
                for client in CLIENT_NAMES}

    def _end(self, client):
        session = self.sessions.pop(client, None)
        if session is not None:
            session.close()
        self.next_check.pop(client, None)
        self.errors.pop(client, None)

    def _verify(self, client, interactive):
        paths = tuple(guard_targets(client, configured_app_path(client)))
        if not paths or package_changed(client, paths[0]):
            raise RuntimeError("安装路径正在变化，请稍后重新应用保护。")
        session = self.sessions.get(client)
        if session is not None and session.healthy() and same_install(client, session.paths[0], paths[0]):
            if paths != session.paths:
                session.refresh(paths, None)
                self.journal.event(client, "DNS / UDP 保护已跟随新程序路径")
        elif interactive:
            candidate = NetworkShield(client, paths)
            try:
                candidate.bind(None)
            except Exception:
                candidate.close()
                raise
            # Replace only after the new dynamic session has acknowledged its filters.
            self._end(client)
            self.sessions[client] = candidate
            self.journal.event(client, "已启用 DNS / UDP 保护", detail=f"已核验 {len(paths)} 个程序，保留内网")
        else:
            raise RuntimeError("DNS / UDP 保护未校验，请在网络诊断中重新应用。")
        self.errors.pop(client, None)
        self.next_check[client] = monotonic() + 4

    def configure(self, client, enable, running):
        path = self._path(client)
        if not enable:
            path.unlink(missing_ok=True)
            self.enabled.discard(client)
            self._end(client)
            self.journal.event(client, "已取消 DNS / UDP 临时保护，原防直连设置不变")
            return
        if running:
            try:
                self._verify(client, True)
            except Exception:
                if client in self.enabled:
                    self.errors[client] = "保护未校验，请重新应用"
                raise
        if client not in self.enabled:
            try:
                atomic_write(path, b"1\n")
            except OSError:
                self._end(client)
                raise
            self.enabled.add(client)
        if not running:
            self.errors.pop(client, None)
            self.journal.event(client, "已保存 DNS / UDP 保护，下次开启专用代理时授权")

    def ensure(self, client, *, interactive):
        if client not in self.enabled:
            return False
        try:
            self._verify(client, interactive)
        except Exception:
            self.errors[client] = "保护未校验，请重新应用"
            raise
        return True

    def poll(self, active, notify, *, recheck_paths=False):
        # Only a user action may create an elevated helper. A timer can refresh
        # an already verified installation but can never grant network access.
        now = monotonic()
        for client, session in tuple(self.sessions.items()):
            if client not in active:
                self._end(client)
                continue
            try:
                if not session.healthy():
                    raise RuntimeError("保护助手已退出")
                if not recheck_paths and now < self.next_check[client]:
                    continue
                self.next_check[client] = now + 4
                main = session.paths[0]
                if (recheck_paths or client in self.errors or not main.is_file() or package_changed(client, main)
                        or set(installed_helpers(client, main)).difference(session.paths)):
                    self._verify(client, False)
            except Exception:
                if client not in self.errors:
                    self.errors[client] = "保护未确认，请重新应用"
                    notify(client, "DNS / UDP 保护未确认，请到「网络诊断」重新应用。")

    def close(self):
        for client in tuple(self.sessions):
            self._end(client)
