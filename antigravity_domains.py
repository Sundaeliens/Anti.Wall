"""Local, bounded domain observations. The proxy worker never waits on DNS or disk."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import date, datetime, timedelta
from ipaddress import ip_address
import json
from pathlib import Path
import sqlite3
from time import monotonic

from antigravity_connection_watch import _public_tcp
from antigravity_dns_cache import lookup_cached_domains
from antigravity_route_log import _label, connection_host
from antigravity_system import normalize_domain


KEEP_DAYS = 30
MAX_ROWS = 50000
_MAX_PENDING = 8192
_DNS_INTERVAL = 12
SHARED = {"system": "系统代理", "tun": "TUN"}
TCP = "公网 TCP"
TUN_TCP = "公网 TCP · TUN"
SCHEMA = """
CREATE TABLE IF NOT EXISTS observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    day TEXT NOT NULL, client TEXT NOT NULL, app TEXT NOT NULL,
    source TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL,
    route TEXT NOT NULL, process TEXT NOT NULL, pid INTEGER NOT NULL,
    first TEXT NOT NULL, last TEXT NOT NULL, hits INTEGER NOT NULL,
    dns TEXT NOT NULL DEFAULT '[]',
    UNIQUE (day, client, source, host, port, route, process)
)
"""
UPSERT = """
INSERT INTO observations
    (day, client, app, source, host, port, route, process, pid, first, last, hits)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,1)
    ON CONFLICT(day,client,source,host,port,route,process) DO UPDATE SET
    last=excluded.last, hits=hits+1, pid=excluded.pid, app=excluded.app
    RETURNING id
"""


def history_path(directory):
    return Path(directory) / "logs" / "domains.sqlite3"


def _ip(host):
    try:
        return ip_address(host)
    except ValueError:
        return None


def _domain(host):
    try:
        return normalize_domain(host) if connection_host(host) else ""
    except ValueError:
        return ""


def _cutoff():
    return (date.today() - timedelta(days=KEEP_DAYS - 1)).isoformat()


def read_day(path, day):
    """Read one local day without creating an empty file or writing to the database."""
    if day < _cutoff() or not path.is_file():
        return []
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=.4)) as db:
        # The first writer can have created the file but not committed the schema yet.
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='observations'").fetchone():
            return []
        db.row_factory = sqlite3.Row
        return [dict(row) for row in db.execute(
            "SELECT * FROM observations WHERE day=? ORDER BY last DESC, id DESC", (day,))]


def candidates(row):
    if not _ip(row["host"]):
        host = _domain(row["host"])
        return (host,) if host else ()
    try:
        values = json.loads(row["dns"])
    except (TypeError, ValueError):
        return ()
    return tuple(name for value in values if (name := _domain(value))) if isinstance(values, list) else ()


class DomainMonitor:
    def __init__(self, directory, names, health):
        self.path = history_path(directory)
        self.disabled = Path(directory) / "domain-monitor.disabled"
        self.enabled = not self.disabled.exists()
        self.names = names
        self.health = health
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="domain-history")
        self._batch = []
        self._writing = None
        self._due = 0
        self._warning = ""
        self._sample_error = ""
        self._dns_due = 0
        self._pending = {}
        self._next_prune = 0
        self._dns_warning = ""
        self.tun_active = False
        if self.path.is_file():
            self._writing = self._executor.submit(self._write, [])

    def set_enabled(self, enabled):
        if enabled:
            self.disabled.unlink(missing_ok=True)
        else:
            self.disabled.touch()
        self.enabled = enabled

    def clear(self):
        # Queue after any in-flight cache lookup. An old answer must not restore
        # observations once the user has cleared the history.
        def clear_history():
            self._pending.clear()
            if self.path.is_file():
                with closing(sqlite3.connect(self.path, timeout=1)) as db, db:
                    db.execute("PRAGMA secure_delete=ON")
                    db.execute("DELETE FROM observations")
            return ""
        self._batch.clear()
        self._writing = self._executor.submit(clear_history)
        return self._writing

    def _report(self, message, sample=False):
        if sample:
            if message == self._sample_error:
                return
            self._sample_error = message
        elif message != self._warning:
            self._warning = message
        else:
            return
        self.health(self._sample_error + self._warning)

    def connection(self, source, host, port, chain, owner):
        shared = source in SHARED
        client = owner if shared and owner in self.names else source
        self._record(client, SHARED.get(source, "专用代理"), host, port, chain, "", 0)

    def public(self, client, ip, port, process, pid):
        self._record(client, TUN_TCP if self.tun_active else TCP, ip, port, "",
                     _label(Path(process).name), pid)

    def _record(self, client, source, host, port, route, process, pid):
        if not self.enabled:
            return
        if len(self._batch) >= _MAX_PENDING:
            self._report("监控队列已满，部分观测未记录。")
            return
        if not isinstance(host, str) or "%" in host or not isinstance(port, int) or not 0 < port < 65536:
            return
        address = _ip(host)
        host = str(address) if address else _domain(host)
        if not host:
            return
        now = datetime.now().isoformat(sep=" ", timespec="seconds")
        app = self.names.get(client, SHARED.get(client, "未知应用"))
        # The journal sanitizes each hop individually. Keep the last (exit) hop.
        self._batch.append((now[:10], client, _label(app), source, host, port,
                            route[-1024:], process, pid, now, now))

    def _finish(self):
        if self._writing:
            try:
                self._report(self._writing.result())
            except Exception as exc:
                self._report(f"监控记录写入失败（{type(exc).__name__}），请检查配置目录。")
            self._writing = None

    def flush(self, sample_error=""):
        self._report(sample_error, sample=True)
        if self._writing and not self._writing.done():
            return
        self._finish()
        now = monotonic()
        if now < self._due or not (self._batch or self._pending or
                                   (self._next_prune and self._next_prune <= now)):
            return
        self._due = now + 1
        batch, self._batch = self._batch, []
        self._writing = self._executor.submit(self._write, batch)

    def close(self):
        self._finish()
        if self._batch:
            self._writing = self._executor.submit(self._write, self._batch, final=True)
            self._finish()
        self._executor.shutdown(wait=True)

    def _write(self, batch, final=False):
        # Only this worker accesses the DNS batch and writes to SQLite.
        now = monotonic()
        if batch or now >= self._next_prune:
            self.path.parent.mkdir(exist_ok=True, parents=True)
            with closing(sqlite3.connect(self.path, timeout=1)) as db, db:
                db.execute(SCHEMA)
                for item in batch:
                    ident, = db.execute(UPSERT, item).fetchone()
                    address = _ip(item[4])
                    if address and _public_tcp(address) and len(self._pending) < _MAX_PENDING:
                        self._pending[ident] = str(address)
                if now >= self._next_prune:
                    db.execute("DELETE FROM observations WHERE day < ?", (_cutoff(),))
                    db.execute("DELETE FROM observations WHERE id IN "
                               "(SELECT id FROM observations ORDER BY last DESC, id DESC LIMIT -1 OFFSET ?)",
                               (MAX_ROWS,))
                    self._next_prune = now + 600
        if self._pending and now >= self._dns_due and not final:
            requested, self._pending = self._pending, {}
            self._dns_due = now + _DNS_INTERVAL
            try:
                answers = lookup_cached_domains(set(requested.values()))
            except Exception:
                self._dns_warning = "无法读取 Windows DNS 缓存，已保留原始 IP。"
                return self._dns_warning
            self._dns_warning = ""
            if answers:
                with closing(sqlite3.connect(self.path, timeout=1)) as db, db:
                    for ident, ip in requested.items():
                        hosts = {_domain(h) for h in answers.get(ip, ())} - {""}
                        if not hosts:
                            continue
                        row = db.execute("SELECT dns FROM observations WHERE id=? AND host=?", (ident, ip)).fetchone()
                        if row:
                            names = sorted(hosts.union(json.loads(row[0])))[:32]
                            db.execute("UPDATE observations SET dns=? WHERE id=?", (json.dumps(names), ident))
        return self._dns_warning
