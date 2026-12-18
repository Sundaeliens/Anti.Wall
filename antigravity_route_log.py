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
_SENSITIVE = re.compile(r"://|[a-z]:[\\/]|\\\\|(?:^|[?&\s])(?:token|auth|key|password|secret)\s*="
                        r"|\bBearer\s+|\bsk-[a-z0-9]{8}", re.I)
_HOST = re.compile(r"(?:[A-Za-z0-9_][A-Za-z0-9_-]{0,62}\.)*[A-Za-z0-9_][A-Za-z0-9_-]{0,62}\.?")


def _label(value):
    text = " ".join(str(value).split())
    if _SENSITIVE.search(text):
        return "（已隐藏）"
    return text[:240]


def connection_host(host, sniff_host=None, destination_ip=None):
    """Prefer an observed hostname to an IP, never a URL or a rule payload."""
    for name in (host, sniff_host):
        if (isinstance(name, str) and len(name) <= 253 and _HOST.fullmatch(name)
                and not name.rstrip(".").rsplit(".", 1)[-1].isdigit() and not _SENSITIVE.search(name)):
            return name
    for address in (host, destination_ip):
        if isinstance(address, str) and address and "%" not in address:
            try:
                return str(ipaddress.ip_address(address))
            except ValueError:
                continue
    return None


def _target(host, port):
    if not host:
        return "未知目标"
    if ":" in host:
        host = f"[{host}]"
    return f"{host}:{port}" if str(port).isascii() and str(port).isdecimal() else host


class RouteJournal:
    MAX_BYTES = 1024 * 1024
    BACKUPS = 2
    POLL_SECONDS = 1

    def __init__(self, data_dir):
        self.path = Path(data_dir) / "logs" / LOG_FILENAME
        self.last_error = ""
        self.on_connection = None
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

    def _notify(self, client, ident, host, port, chain, owners):
        if self.on_connection is None or not host:
            return
        if isinstance(port, str) and re.fullmatch(r"[0-9]{1,5}", port):
            port = int(port)
        if type(port) is not int or not 1 <= port <= 65535:
            return
        owner = client
        if client in ("system", "tun"):
            owner = owners.get(ident) if isinstance(owners, dict) else None
            if not isinstance(owner, str) or owner not in self._app_names or owner in ("system", "tun"):
                owner = None
        try:
            self.on_connection(client, host, port, chain, owner)
        except Exception:
            pass  # An optional observer must not interrupt route or traffic sampling.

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
            port = None if client == "tun" else core.port
            try:
                connections = core.connection_snapshot()
            except (OSError, http.client.HTTPException, RuntimeError, ValueError) as exc:
                name = type(exc).__name__
                if self._poll_errors.get(client) != name and self.event(
                        client, "代理连接采样失败", port=port, detail=name):
                    self._poll_errors[client] = name
                continue
            if client in self._poll_errors and self.event(client, "代理连接采样恢复", port=port):
                del self._poll_errors[client]
            sample = getattr(core, "traffic_sample", None)
            owners = sample.get("owners") if isinstance(sample, dict) else None
            # Presence means observed. Retry failed log writes without delivering
            # the same connection to the observer twice.
            seen = self._seen.setdefault(client, {})
            for ident in seen.keys() - connections.keys():
                del seen[ident]
            writable = True
            source = "虚拟网卡=AntiWallTun" if client == "tun" else f"本机端口=127.0.0.1:{port}"
            for ident, (host, remote_port, chain) in connections.items():
                if seen.get(ident):
                    continue
                host = connection_host(host)
                route = " → ".join(_label(hop) for hop in chain)
                if ident not in seen:
                    self._notify(client, ident, host, remote_port, route, owners)
                fields = [self._app_name(client), "观察到代理连接", source,
                          f"目标={_target(host, remote_port)}", "实际代理链=" + route]
                writable = writable and self._write(fields)
                seen[ident] = writable
        return True
