"""Per-listener counters and provider-reported quotas, owned by the picker worker."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from hashlib import sha256
import json
import time

from antigravity_quota import fetch_quota
from antigravity_settings import atomic_write


SYNC_SECONDS = 600
SAVE_SECONDS = 30


def _source_key(entry):
    # Renaming a subscription retains its counters. Reusing a row for another
    # account must not reuse them or accept an in-flight result for the old URL.
    return sha256(json.dumps([entry["id"], entry["kind"], entry["source"]]).encode()).hexdigest()


def _count(value):
    return type(value) is int and 0 <= value < 10**22


def _load(path, today):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        daily = data.get("daily", {}) if data.get("day") == today else {}
        accounts = {}
        for key, row in data.get("accounts", {}).items():
            if (all(_count(row.get(k)) for k in ("used", "total", "updated", "extra"))
                    and row["total"] and (row.get("expire") is None or _count(row["expire"]))):
                accounts[key] = {k: row.get(k) for k in ("used", "total", "updated", "expire", "extra")}
        return accounts, Counter({k: v for k, v in daily.items() if _count(v)})
    except (OSError, ValueError, AttributeError, TypeError):
        # A missing or damaged statistics cache must never stop the proxy.
        return {}, Counter()


def _delta(value, before):
    return value - before if value >= before else value


class TrafficMonitor:
    def __init__(self, store):
        self.path = store.data_dir / "traffic.json"
        self.verge_dir = store.verge_dir
        self.day = date.today().isoformat()
        self.accounts, self.daily = _load(self.path, self.day)
        self.entries = {}
        self.groups = {}
        self.stale = set()
        self.pending = {}
        self.pool = ThreadPoolExecutor(max_workers=3, thread_name_prefix="subscription-usage")
        self.previous = {}
        self.up = self.down = 0
        self.dirty = False
        self.next_sync = 0
        self.next_save = time.monotonic() + SAVE_SECONDS

    def _save(self):
        self.next_save = time.monotonic() + SAVE_SECONDS
        if not self.dirty:
            return
        state = dict(day=self.day, daily=self.daily, accounts=self.accounts)
        try:
            atomic_write(self.path, json.dumps(state, indent=2).encode("utf-8"))
            self.dirty = False
        except OSError:
            # Continue metering in memory and retry on the next periodic save.
            pass

    def _accept(self, key, quota):
        old = self.accounts.get(key)
        if not quota:
            if old:
                self.stale.add(key)
            else:
                self.stale.discard(key)
            return
        self.stale.discard(key)
        # Refreshing an imported Clash profile may return the exact same
        # snapshot. In that case keep the local bytes since that snapshot.
        if old and all(old[k] == v for k, v in quota.items()):
            return
        self.accounts[key] = dict(quota, extra=0)
        self.dirty = True

    def subscriptions(self, entries, downloaded=None):
        self.entries = {_source_key(e): e for e in entries}
        self.groups = {e["name"]: key for key, e in self.entries.items()}
        self.stale.intersection_update(self.entries)
        for key in self.accounts.keys() - self.entries.keys():
            del self.accounts[key]
            self.dirty = True
        for key in self.pending.keys() - self.entries.keys():
            self.pending.pop(key).cancel()
        if downloaded is not None:
            for key, entry in self.entries.items():
                if entry["id"] in downloaded:
                    if key in self.pending:
                        self.pending.pop(key).cancel()
                    self._accept(key, downloaded[entry["id"]])
        self._save()

    def refresh(self):
        self.next_sync = time.monotonic() + SYNC_SECONDS
        for key, entry in self.entries.items():
            if key not in self.pending:
                self.pending[key] = self.pool.submit(fetch_quota, dict(entry), self.verge_dir)

    def _collect(self):
        for key, task in list(self.pending.items()):
            if not task.done():
                continue
            del self.pending[key]
            try:
                quota = task.result()
            except Exception:
                # Never forward network exceptions (they may contain the URL).
                self.stale.add(key)
            else:
                self._accept(key, quota)
        if not self.pending:
            self._save()

    def _add(self, key, amount):
        if amount and key in self.accounts:
            self.accounts[key]["extra"] += amount
            self.dirty = True

    def _meter(self, client, core, counters, selected, now):
        last = self.previous.get(client)
        if not last or last[0] is not core:
            last = (core, now - 1, {}, selected)
        _, then, before, previous_key = last
        self.previous[client] = (core, now, counters, selected)
        elapsed = max(0.001, now - then)
        if (client not in ("system", "tun") and selected and selected == previous_key
                and counters["up"] is not None and counters["down"] is not None):
            # A dedicated port is pinned to one provider. The core totals
            # include short requests which closed in between two samples.
            up, down = (_delta(counters[k], before.get(k) or 0) for k in ("up", "down"))
            self._add(selected, up + down)
        else:
            # System and TUN also carry DIRECT and may use multiple providers.
            # Attribute only measured proxy chains, never the entire NIC.
            up = down = 0
            old = before.get("connections", {})
            for ident, (group, sent, received) in counters["connections"].items():
                _, a, b = old.get(ident, (None, 0, 0))
                du, dd = _delta(sent, a), _delta(received, b)
                up += du
                down += dd
                self._add(self.groups.get(group), du + dd)
        self.up += up / elapsed
        self.down += down / elapsed
        if up or down:
            self.daily[client] += up + down
            self.dirty = True

    def poll(self, cores, choice):
        now = time.monotonic()
        day = date.today().isoformat()
        if self.day != day:
            self.day = day
            self.daily.clear()
            self.dirty = True
        self.up = self.down = 0
        for client in self.previous.keys() - cores.keys():
            del self.previous[client]
        for client, core in cores.items():
            counters = getattr(core, "traffic_sample", None)
            if isinstance(counters, dict):
                selected = choice(client) if client not in ("system", "tun") else None
                self._meter(client, core, counters, self.groups.get(selected[0]) if selected else None, now)
        if self.pending:
            self._collect()
        if now >= self.next_sync:
            self.refresh()
        if now >= self.next_save:
            self._save()

    def snapshot(self, names):
        rows = []
        for key, entry in self.entries.items():
            info = self.accounts.get(key, {})
            extra = info.get("extra", 0)
            rows.append(dict(id=entry["id"], name=entry["name"], total=info.get("total"),
                             used=info["used"] + extra if info else None, updated=info.get("updated"),
                             expire=info.get("expire"), stale=key in self.stale, estimated=bool(extra)))
        labels = dict(names, system="系统代理", tun="TUN 虚拟网卡")
        by_app = Counter()
        for key, count in self.daily.items():
            by_app[labels.get(key, "已移除应用")] += count
        return dict(rows=rows, up=round(self.up), down=round(self.down), today=sum(self.daily.values()),
                    by_app=dict(by_app), syncing=bool(self.pending),
                    last_sync=max((r["updated"] for r in rows if r["updated"]), default=None))

    def close(self):
        self.pool.shutdown(wait=True, cancel_futures=True)
        self._collect()
