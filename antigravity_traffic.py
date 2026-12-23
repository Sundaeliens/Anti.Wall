"""Daily listener and subscription usage, separate from provider-reported quotas."""

from collections import Counter
from concurrent.futures import Future, ThreadPoolExecutor
from copy import copy
from datetime import date
from hashlib import sha256
import json
import time

from antigravity_quota import fetch_quota
from antigravity_settings import atomic_write


SYNC_SECONDS = 600
SAVE_SECONDS = 30
DEFAULT_QUOTA = dict(enabled=True, minutes=SYNC_SECONDS // 60, via="system", allow_http=False)


def validate_quota(raw):
    if (not isinstance(raw, dict) or set(raw) != DEFAULT_QUOTA.keys()
            or type(raw["enabled"]) is not bool or type(raw["allow_http"]) is not bool
            or type(raw["minutes"]) is not int or not 1 <= raw["minutes"] <= 1440):
        raise ValueError("额度同步间隔请填写 1 至 1440 分钟的整数。")
    via = raw["via"]
    if via not in ("local", "system") and not (
            isinstance(via, dict) and set(via) == {"subscription", "node"}
            and all(isinstance(v, str) and v.strip() for v in via.values())):
        raise ValueError("额度同步方式无效，请重新选择。")
    return dict(raw)


def quota_choice(via, routes):
    if routes is None:
        raise ValueError("额度查询节点列表尚未加载。")
    group = next((e["name"] for e in routes.entries if e["id"] == via["subscription"]), None)
    if not group or via["node"] not in routes.catalog.get(group, ()):
        raise ValueError("指定的额度查询节点不可用，未改走其他网络。请在设置中重新选择。")
    return group, via["node"]


def _node_quotas(routes, choice, entries):
    """One ephemeral listener per batch, never a fallback to a different route."""
    if all(task.cancelled() for _, task in entries):
        return
    try:
        with routes._download_route(choice) as port:
            for entry, future in entries:
                if not future.set_running_or_notify_cancel():
                    continue
                try:
                    result = fetch_quota(entry, routes.store.verge_dir, proxy_port=port)
                except Exception:
                    future.set_exception(ValueError("节点查询额度失败"))
                else:
                    future.set_result(result)
    except Exception:
        for _, future in entries:
            if not future.done() and future.set_running_or_notify_cancel():
                future.set_exception(ValueError("额度查询节点不可用"))


def _source_key(entry):
    # Renaming a subscription retains its counters. Reusing a row for another
    # account must not reuse them or accept an in-flight result for the old URL.
    return sha256(json.dumps([entry["id"], entry["kind"], entry["source"]]).encode()).hexdigest()


def _count(value):
    return type(value) is int and 0 <= value < 10**22


def _counts(row):
    if not isinstance(row, dict):
        return Counter()
    return Counter({k: v for k, v in row.items() if _count(v) and v})


def _load(path, today):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        accounts = {}
        for key, row in data.get("accounts", {}).items():
            if (all(_count(row.get(k)) for k in ("used", "total", "updated", "extra"))
                    and row["total"] and (row.get("expire") is None or _count(row["expire"]))):
                accounts[key] = {k: row.get(k) for k in ("used", "total", "updated", "expire", "extra")}
        if data.get("day") != today:
            return accounts, Counter(), {}
        # Older caches contain listener totals only. They cannot tell us
        # which subscription was used before a node switch.
        breakdown = data.get("by_subscription")
        if not isinstance(breakdown, dict):
            breakdown = {}
        return accounts, _counts(data.get("daily")), {k: _counts(v) for k, v in breakdown.items()}
    except (OSError, ValueError, AttributeError, TypeError):
        # A missing or damaged statistics cache must never stop the proxy.
        return {}, Counter(), {}


def _delta(value, before):
    return value - before if value >= before else value


class TrafficMonitor:
    def __init__(self, store):
        self.path = store.data_dir / "traffic.json"
        self.quota_path = store.data_dir / "quota-sync.json"
        self.options = DEFAULT_QUOTA.copy()
        self.routes = None
        self.quota_error = ""
        self.sync_notice = ""
        try:
            self.options = validate_quota(json.loads(self.quota_path.read_text(encoding="utf-8-sig")))
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            self.options["enabled"] = False
            self.quota_error = "额度设置损坏，已暂停查询。请在「设置 → 额度同步」重新保存。"
        self.verge_dir = store.verge_dir
        self.day = date.today().isoformat()
        self.accounts, self.daily, self.by_subscription = _load(self.path, self.day)
        self.entries = {}
        self.groups = {}
        self.stale = set()
        self.pending = {}
        self.node_batches = set()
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
        state = dict(day=self.day, daily=self.daily, accounts=self.accounts,
                     by_subscription=self.by_subscription)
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
        for records in (self.accounts, self.by_subscription):
            for key in records.keys() - self.entries.keys():
                del records[key]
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

    def configure(self, data):
        settings = validate_quota(data)
        if isinstance(settings["via"], dict) and settings["enabled"]:
            quota_choice(settings["via"], self.routes)
        atomic_write(self.quota_path, json.dumps(settings, indent=2, ensure_ascii=False).encode("utf-8"))
        self.options = settings
        self.quota_error = ""
        self.sync_notice = ""
        self.next_sync = time.monotonic() + settings["minutes"] * 60
        # Do not start queued requests with the old policy. A request already
        # on the wire may finish but cannot overwrite a subsequent refresh.
        for future in self.pending.values():
            future.cancel()
        self.pending.clear()

    def using_node(self):
        # On a settings change requests may already be in flight. Keep the
        # outbound selector pinned until the temporary listener has exited.
        self.node_batches = {task for task in self.node_batches if not task.done()}
        return bool(self.node_batches)

    def refresh(self, *, automatic=False, allow_http=False):
        if self.quota_error or (automatic and not self.options["enabled"]):
            return self.quota_error
        self.next_sync = time.monotonic() + self.options["minutes"] * 60
        via = self.options["via"]
        proxied = []
        for key, entry in self.entries.items():
            if key in self.pending:
                continue
            if entry["kind"] != "url":
                self.pending[key] = self.pool.submit(fetch_quota, dict(entry), self.verge_dir)
            elif (entry["source"].lower().startswith("http://") and not
                  (self.options["allow_http"] if automatic else allow_http)):
                self.stale.add(key)
            elif isinstance(via, dict):
                proxied.append((key, dict(entry)))
            elif via == "local":
                self.pending[key] = self.pool.submit(fetch_quota, dict(entry), self.verge_dir, local=True)
            else:
                self.pending[key] = self.pool.submit(fetch_quota, dict(entry), self.verge_dir)
        if proxied:
            routes = copy(self.routes)
            try:
                choice = quota_choice(via, routes)
            except ValueError as exc:
                self.stale.update(key for key, _ in proxied)
                return str(exc)
            tasks = []
            for key, entry in proxied:
                self.pending[key] = future = Future()
                tasks.append((entry, future))
            self.using_node()
            self.node_batches.add(self.pool.submit(_node_quotas, routes, choice, tasks))
        return ""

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
                if isinstance(self.options["via"], dict) and self.entries[key]["kind"] == "url":
                    self.sync_notice = "指定节点查询额度失败，保留缓存，未切换到其他网络。"
            else:
                self._accept(key, quota)
        if not self.pending:
            self._save()

    def _add(self, key, client, amount):
        if not amount or key not in self.entries:
            return
        # Local counters work even if the subscription has no quota API.
        if key not in self.by_subscription:
            self.by_subscription[key] = Counter()
        self.by_subscription[key][client] += amount
        if key in self.accounts:
            self.accounts[key]["extra"] += amount

    def _meter(self, client, core, counters, selected, now):
        last = self.previous.get(client)
        if not last or last[0] is not core:
            last = (core, now - 1, {"up": 0, "down": 0}, selected)
        _, then, before, previous_key = last
        self.previous[client] = (core, now, counters, selected)
        elapsed = max(0.001, now - then)
        if (client not in ("system", "tun") and selected and selected == previous_key
                and all(sample.get(k) is not None for sample in (before, counters) for k in ("up", "down"))):
            # A dedicated port is pinned to one provider. The core totals
            # include short requests which closed in between two samples.
            up, down = (_delta(counters[k], before[k]) for k in ("up", "down"))
            self._add(selected, client, up + down)
        else:
            # System and TUN also carry DIRECT and may use multiple providers.
            # Attribute only measured proxy chains, never the entire NIC.
            up = down = 0
            old = before.get("connections", {})
            owners = counters.get("owners", {})
            for ident, (group, sent, received) in counters["connections"].items():
                _, a, b = old.get(ident, (None, 0, 0))
                du, dd = _delta(sent, a), _delta(received, b)
                up += du
                down += dd
                self._add(self.groups.get(group), owners.get(ident, client), du + dd)
        self.up += up / elapsed
        self.down += down / elapsed
        if up or down:
            self.daily[client] += up + down
            self.dirty = True

    def switched(self, client, core, choice):
        # DELETE /connections erases per-connection counters. Keep the verified
        # total at the handoff as the baseline for the next subscription.
        prior = self.previous.get(client)
        if prior and prior[0] is core and prior[2] is core.traffic_sample and choice:
            self.previous[client] = (*prior[:3], self.groups.get(choice[0]))

    def poll(self, cores, choice, *, final=False):
        now = time.monotonic()
        day = date.today().isoformat()
        if self.day != day:
            self.day = day
            self.daily.clear()
            self.by_subscription.clear()
            self.dirty = True
        speed = self.up, self.down
        self.up = self.down = 0
        if not final:
            for client in self.previous.keys() - cores.keys():
                del self.previous[client]
        for client, core in cores.items():
            counters = getattr(core, "traffic_sample", None)
            if isinstance(counters, dict):
                selected = choice(client) if client not in ("system", "tun") else None
                self._meter(client, core, counters, self.groups.get(selected[0]) if selected else None, now)
        if final:
            self.up, self.down = speed
            return
        if self.pending:
            self._collect()
        if now >= self.next_sync and self.options["enabled"]:
            self.sync_notice = self.refresh(automatic=True) or self.sync_notice
        if now >= self.next_save:
            self._save()

    def snapshot(self, names):
        labels = dict(names, system="系统代理", tun="TUN 虚拟网卡")

        def by_app(counts):
            result = Counter()
            for client, amount in counts.items():
                result[labels.get(client, "已移除应用")] += amount
            return dict(result)

        rows = []
        for key, entry in self.entries.items():
            info = self.accounts.get(key, {})
            extra = info.get("extra", 0)
            usage = self.by_subscription.get(key, {})
            rows.append(dict(id=entry["id"], name=entry["name"], total=info.get("total"),
                             today=sum(usage.values()), by_app=by_app(usage),
                             used=info["used"] + extra if info else None, updated=info.get("updated"),
                             expire=info.get("expire"), stale=key in self.stale, estimated=bool(extra)))
        return dict(rows=rows, up=round(self.up), down=round(self.down), today=sum(self.daily.values()),
                    by_app=by_app(self.daily), syncing=bool(self.pending),
                    last_sync=max((r["updated"] for r in rows if r["updated"]), default=None))

    def close(self):
        for future in self.pending.values():
            future.cancel()
        self.pool.shutdown(wait=True, cancel_futures=True)
        self._collect()
