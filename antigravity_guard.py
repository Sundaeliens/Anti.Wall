"""Per-client intent lives beside the EXE. Windows owns the persistent blocking rules."""

import json
from pathlib import Path
from time import monotonic

from antigravity_clients import CLIENT_NAMES
from antigravity_firewall import NodeLock, clear_guard, guard_matches, sync_guard
from antigravity_guard_targets import guard_targets, installed_helpers, package_changed, same_install
from antigravity_settings import atomic_write, configured_app_path


_PATH_CHECK_SECONDS = 15
_LOCK_CHECK_SECONDS = 2
_INSTALL_TIMEOUT = 120


class ClientProtection:
    def __init__(self, data_dir, journal):
        self.directory = Path(data_dir) / "protection"
        self.journal = journal
        self.status = {}
        self.locks = {}
        self._path_checks = {}
        self._install_deadlines = {}
        self.auto = set()
        for client in CLIENT_NAMES:
            try:
                if self.options(client)["reconnect"]:
                    self.auto.add(client)
            except (ValueError, OSError):
                self.status[client] = "配置异常，待校验"

    def marker(self, client):
        if client not in CLIENT_NAMES:
            raise ValueError("未知客户端。")
        return self.directory / (client + ".enabled")

    def options(self, client):
        try:
            raw = self.marker(client).read_bytes().strip()
        except FileNotFoundError:
            return dict(guard=False, locked=False, reconnect=False)
        if raw == b"1":  # Legacy opt-in did not include either new feature.
            return dict(guard=True, locked=False, reconnect=False)
        try:
            data = json.loads(raw)
            if (isinstance(data, dict) and set(data) == {"guard", "locked", "reconnect"}
                    and all(type(v) is bool for v in data.values()) and (data["guard"] or not data["locked"])):
                return data
        except ValueError:
            pass
        raise ValueError("防直连配置损坏，请在防直连窗口重新应用设置。")

    def _save(self, client, guard, locked, reconnect):
        marker = self.marker(client)
        if not (guard or reconnect):
            marker.unlink(missing_ok=True)
        else:
            data = dict(guard=guard, locked=locked, reconnect=reconnect)
            atomic_write(marker, json.dumps(data).encode("ascii"))
        (self.auto.add if reconnect else self.auto.discard)(client)

    def requested(self, client):
        return self.options(client)["guard"]

    def states(self):
        states = {}
        for client in CLIENT_NAMES:
            try:
                flags = self.options(client)
                initial = "待校验" if flags["guard"] else ("仅自动接回" if flags["reconnect"] else "本副本未设置")
                states[client] = dict(flags, status=self.status.get(client, initial))
            except (ValueError, OSError):
                states[client] = dict(guard=False, locked=False, reconnect=False, status="配置异常，请重新应用")
        return states

    def failed(self, client, message, exc):
        self.status[client] = message
        code = getattr(exc, "safe_code", None)
        detail = type(exc).__name__ if code is None else f"{exc}（代码 {code}）"
        self.journal.event(client, message, detail=detail)

    def enable(self, client):
        # Persist intent first. A failed install or cancelled UAC prompt must never
        # make the next launch silently fall back to an unprotected connection.
        if not self.requested(client):
            self._save(client, True, False, client in self.auto)
        return self.ensure(client)

    def configure(self, client, guard, locked, reconnect, process=None):
        if locked and not guard:
            raise ValueError("锁定节点需要同时启用防直连。")
        if not guard:
            self.disable(client, reconnect)
            return
        # Record stronger intent before elevation. Never weaken a saved lock
        # or arm a new automatic restart until the requested policy succeeds.
        try:
            already_requested = self.requested(client)
        except ValueError:
            # A damaged marker already prevents launch. Keep it until a
            # successful explicit reapply, unless upgrading to a lock.
            already_requested = True
        if locked or not already_requested:
            self._save(client, True, locked, reconnect and client in self.auto)
        self._apply(client, locked, process)
        self._save(client, True, locked, reconnect)
        self.journal.event(client, "防直连选项已保存",
                           detail=f"锁定节点={int(locked)}，自动接回={int(reconnect)}")

    def ensure(self, client, process=None):
        flags = self.options(client)
        if flags["guard"]:
            self._apply(client, flags["locked"], process)

    def _stop(self, client):
        self._path_checks.pop(client, None)
        self._install_deadlines.pop(client, None)
        lock = self.locks.pop(client, None)
        if lock is not None:
            lock.close()

    def _apply(self, client, locked, process):
        try:
            paths = tuple(guard_targets(client, configured_app_path(client)))
            if not paths:
                raise RuntimeError("未识别到可保护的客户端程序。")
            lock = self.locks.get(client)
            if locked:
                if lock is None or lock.paths != paths or not lock.healthy():
                    self._stop(client)
                    lock = self.locks[client] = NodeLock(client, paths)
                lock.bind(process)
            else:
                self._stop(client)
                if not guard_matches(client, paths):
                    sync_guard(client, paths)
        except Exception as exc:
            self._stop(client)
            self.failed(client, "节点锁未确认，请重试" if locked else "防直连校验失败", exc)
            raise
        self._remember_paths(client, paths)
        self.status[client] = ("节点锁已校验" if process else "已锁定，待开代理") if locked else f"上次校验 {len(paths)} 个程序"
        names = "、".join(sorted({path.name for path in paths}))
        self.journal.event(client, "节点锁已校验" if locked else "防直连规则已校验", detail=f"程序数={len(paths)}；{names}")

    def _remember_paths(self, client, paths):
        self._install_deadlines.pop(client, None)
        interval = _LOCK_CHECK_SECONDS if client in self.locks else _PATH_CHECK_SECONDS
        self._path_checks[client] = (monotonic() + interval, paths)

    def previous_binding(self, client):
        pending = self._install_deadlines.get(client)
        return pending[1] if pending else self.locks[client].bound

    def renew(self, client, process, *, recheck=False):
        """Only renew an existing, authorized lock. Never elevate from a background poll."""
        lock = self.locks.get(client)
        if lock is None or not lock.healthy():
            raise RuntimeError("节点锁助手不可用。")
        try:
            paths = tuple(guard_targets(client, configured_app_path(client)))
            if not paths or package_changed(client, paths[0]):
                raise ValueError("桌面包正在更新。")
        except (OSError, ValueError):
            # Installers can remove the main EXE, alias or language server briefly.
            # Keep the deny policy and withdraw the port during this interval.
            if lock.bound is not None:
                self.bind(client, None)
            now = monotonic()
            if client not in self._install_deadlines:
                self._install_deadlines[client] = (now + _INSTALL_TIMEOUT, process)
                self.status[client] = "等待安装完成，暂停放行"
                self.journal.event(client, "安装文件暂不可用，已暂停放行并等待重新校验")
            if now >= self._install_deadlines[client][0]:
                raise RuntimeError("更新后无法确认受保护程序。") from None
            self._path_checks[client] = (now + _LOCK_CHECK_SECONDS, lock.paths)
            return False
        if not same_install(client, lock.paths[0], paths[0]):
            raise RuntimeError("无法确认是同一安装，未自动切换防护。")
        if lock.paths != paths or recheck:
            lock.refresh(paths, process)
            self.journal.event(client, "更新后已自动校验防直连规则", detail=f"程序数={len(paths)}，保留原节点锁")
        else:
            lock.bind(process)
        self._remember_paths(client, paths)
        self.status[client] = "节点锁已校验" if process else "已锁定，待开代理"
        return True

    def isolate(self, client):
        """Drop the dynamic grants only. The persistent WFP blocks must remain."""
        self._stop(client)
        self.status[client] = "已停止放行，待校验"

    def bind(self, client, process):
        lock = self.locks.get(client)
        if lock is not None:
            try:
                lock.bind(process)
                if client in self._path_checks:  # Binding a port cannot confirm new image paths.
                    self.status[client] = "节点锁已校验" if process else "已锁定，待开代理"
            except Exception as exc:
                self._stop(client)
                self.failed(client, "节点锁未确认，请重试", exc)
                raise

    def poll(self, cores, notify, *, refresh=None, failed=None):
        for client, lock in list(self.locks.items()):
            if client not in cores and lock.bound is not None:
                try:
                    self.bind(client, None)
                    continue
                except Exception:
                    pass
            elif lock.healthy():
                continue
            self._stop(client)
            self.status[client] = "节点锁异常，待校验"
            (failed or notify)(client, "节点锁未能确认端口，已停止临时放行。请在防直连窗口重新校验。")

        # A normal path-only guard still needs explicit authorization. A live
        # lock has an already authorized helper that can rotate its own paths.
        now = monotonic()
        for client, (deadline, paths) in list(self._path_checks.items()):
            if now < deadline:
                continue
            main = paths[0]
            try:
                if client in self._install_deadlines:
                    reason = "等待安装完成"
                elif not main.is_file() or main.resolve(strict=True) != main or package_changed(client, main):
                    reason = "原程序路径已失效"
                elif set(installed_helpers(client, main)).difference(paths):
                    reason = "新增辅助程序未受保护"
                else:
                    self._remember_paths(client, paths)
                    continue
            except (OSError, ValueError, RuntimeError):
                reason = "程序路径检查失败"
            if client in self.locks and refresh is not None:
                try:
                    refresh(client)
                except Exception as exc:
                    self.isolate(client)
                    self.failed(client, "更新后防直连校验失败", exc)
                    (failed or notify)(client, "防护刷新失败，已停止放行，请重新校验。")
                continue
            del self._path_checks[client]
            self.status[client] = reason + "，待校验"
            notify(client, reason + "。请在防直连窗口点「应用 / 校验」，成功后保存任务并重启客户端。")

    def close(self):
        self._path_checks.clear()
        for client in list(self.locks):
            self._stop(client)

    def disable(self, client, reconnect=False):
        # Removal works even after an update/uninstall or loss of the marker.
        try:
            self._stop(client)
            clear_guard(client)
            self._save(client, False, False, reconnect)
        except Exception as exc:
            self.failed(client, "防直连解除未完成", exc)
            raise
        self.status[client] = "仅自动接回" if reconnect else "已解除"
        self.journal.event(client, "防直连已解除", detail=f"自动接回={int(reconnect)}")
