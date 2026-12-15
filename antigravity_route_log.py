"""Local route diagnostics. Connection records contain only fields chosen for this log."""

from datetime import datetime
import http.client
import ipaddress
import os
from pathlib import Path
import re
import time

from antigravity_clients import CLIENT_NAMES


LOG_FILENAME = "antiwall.log"
_SENSITIVE = re.compile(r"://|(?:^|[?&\s])(?:token|auth|key|password|secret)\s*=|\bBearer\s+|\bsk-[a-z0-9]{8}", re.I)


def _label(value):
    text = " ".join(str(value).split())
    if _SENSITIVE.search(text):
        return "（已隐藏）"
    return text[:240]


def _target(host, port):
    if not isinstance(host, str) or "%" in host:
        return "未知目标"
    try:
        address = ipaddress.ip_address(host)
        host = f"[{address}]" if address.version == 6 else str(address)
    except ValueError:
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,253}", host):
            return "未知目标"
    return f"{host}:{port}" if str(port).isascii() and str(port).isdecimal() else host


class RouteJournal:
    MAX_BYTES = 1024 * 1024
    BACKUPS = 2
    POLL_SECONDS = 1

    def __init__(self, data_dir):
        self.path = Path(data_dir) / "logs" / LOG_FILENAME
        self.last_error = ""
        self._next_poll = 0.0
        self._seen = {}
        self._poll_errors = {}
        self._app_names = dict(CLIENT_NAMES)

    def set_app_names(self, names):
        self._app_names = {**CLIENT_NAMES, **{client: _label(name).replace("|", "｜")
                                              for client, name in names.items()}}

    def _app_name(self, client):
        return "Anti.Wall" if client is None else self._app_names.get(client, "自定义应用")

    def _write(self, fields):
        stamp = datetime.now().astimezone().isoformat(sep=" ", timespec="seconds")
        line = (" | ".join([stamp, *fields]) + "\n").encode("utf-8", errors="replace")
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self.path.exists() and self.path.stat().st_size + len(line) > self.MAX_BYTES:
                for n in range(self.BACKUPS, 0, -1):
                    previous = self.path if n == 1 else self.path.with_suffix(f".log.{n - 1}")
                    if previous.exists():
                        os.replace(previous, self.path.with_suffix(f".log.{n}"))
            with self.path.open("ab") as file:
                file.write(line)
        except OSError as exc:
            code = getattr(exc, "winerror", None) or exc.errno
            self.last_error = f"无法写入诊断日志（{type(exc).__name__} {code}）：{self.path}"
            return False
        self.last_error = ""
        return True

    def event(self, client, action, *, port=None, choice=None, detail=None):
        fields = [self._app_name(client), _label(action)]
        if port is not None:
            fields.append(f"本机端口=127.0.0.1:{int(port)}")
        if choice:
            group, node = choice
            fields.append(f"所选节点={_label(group)} / {_label(node)}")
        if detail:
            fields.append(_label(detail))
        return self._write(fields)

    def seconds_to_poll(self):
        return max(0.05, self._next_poll - time.monotonic())

    def poll(self, cores):
        now = time.monotonic()
        if now < self._next_poll:
            return False
        self._next_poll = now + self.POLL_SECONDS
        for client in self._seen.keys() | self._poll_errors.keys():
            if client not in cores:
                self._seen.pop(client, None)
                self._poll_errors.pop(client, None)
        for client, core in cores.items():
            try:
                connections = core.connection_snapshot()
            except (OSError, http.client.HTTPException, RuntimeError, ValueError) as exc:
                name = type(exc).__name__
                if self._poll_errors.get(client) != name and self.event(
                        client, "代理连接采样失败", port=core.port, detail=name):
                    self._poll_errors[client] = name
                continue
            if client in self._poll_errors and self.event(client, "代理连接采样恢复", port=core.port):
                del self._poll_errors[client]
            seen = self._seen.setdefault(client, set())
            seen.intersection_update(connections)
            for ident, (host, remote_port, chain) in connections.items():
                if ident in seen:
                    continue
                source = "虚拟网卡=AntiWallTun" if client == "tun" else f"本机端口=127.0.0.1:{core.port}"
                fields = [self._app_name(client), "观察到代理连接", source,
                          f"目标={_target(host, remote_port)}", "实际代理链=" + " → ".join(_label(hop) for hop in chain)]
                if not self._write(fields):
                    break
                seen.add(ident)
        return True
