"""Subscription timing and isolated downloads. Only the picker worker publishes changes."""

from concurrent.futures import CancelledError
from copy import copy
from datetime import datetime, timedelta
import json
import re
from threading import Event
import time
from typing import NamedTuple

from antigravity_settings import atomic_write
from antigravity_subscriptions import DownloadError


DEFAULT_SCHEDULE = {"enabled": True, "time": "09:00", "startup": False}


class PreparedSubscriptions(NamedTuple):
    entries: list
    profiles: dict
    catalog: dict
    quotas: dict


def validate_schedule(settings):
    if not isinstance(settings, dict) or not all(isinstance(settings.get(k), bool) for k in ("enabled", "startup")):
        raise ValueError("请检查自动更新开关。")
    clock = settings.get("time")
    if not isinstance(clock, str) or not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", clock):
        raise ValueError("请按 24 小时制填写时间，如 09:00。")
    return {key: settings[key] for key in DEFAULT_SCHEDULE}


def save_schedule(directory, settings):
    clean = validate_schedule(settings)
    atomic_write(directory / "subscription-update.json", json.dumps(clean, indent=2).encode("utf-8"))
    return clean


class UpdateSchedule:
    def __init__(self, directory, now):
        self.error = ""
        try:
            raw = (directory / "subscription-update.json").read_text(encoding="utf-8-sig")
            settings = validate_schedule(json.loads(raw))
        except FileNotFoundError:
            settings = DEFAULT_SCHEDULE.copy()
        except (OSError, ValueError):
            # Never start a download when the user's opt-out cannot be read.
            settings = dict(DEFAULT_SCHEDULE, enabled=False)
            self.error = "无法读取 subscription-update.json，自动更新已暂停，请在订阅管理中重新保存设置。"
        self.reset(settings, now)
        if settings["enabled"] and settings["startup"]:
            self.due = now

    def reset(self, settings, now):
        self.settings = settings
        if settings["enabled"]:
            hour, minute = map(int, settings["time"].split(":"))
            today = datetime.fromtimestamp(now).replace(hour=hour, minute=minute, second=0, microsecond=0)
            if today.timestamp() <= now:
                today += timedelta(days=1)
            self.due = today.timestamp()
        else:
            self.due = float("inf")

    def take_due(self, now):
        if now < self.due:
            return False
        # One catch-up after sleep, never a burst of overdue downloads.
        self.reset(self.settings, now)
        return True


def retry_nodes(catalog, preferred):
    """Try distinct known choices, then spread spare attempts across subscriptions."""
    choices = []
    for choice in preferred:
        if choice and choice[1] in catalog.get(choice[0], ()) and choice not in choices:
            choices.append(choice)
    for index in range(3):
        for group, names in catalog.items():
            if len(choices) >= 3:
                return choices[:3]
            if index < len(names) and (group, names[index]) not in choices:
                choices.append((group, names[index]))
    return choices[:3]


class SubscriptionBatch:
    """Use immutable catalog snapshots and a private quota buffer on the downloader thread."""

    def __init__(self, routes, system_choice=None):
        self.store = copy(routes.store)
        self.entries, self.profiles, self.catalog = routes.entries, routes.profiles, routes.catalog
        self.preview = routes.read_catalog
        self.proxy = routes._download_route
        states = routes.states()
        active = [s["choice"] for s in states.values() if s["enabled"]]
        self.nodes = retry_nodes(self.catalog, [*active, system_choice, *(s["choice"] for s in states.values())])
        self.cancel = Event()
        self.messages = []

    def _prepare(self, proposed, previous, refresh_ids, via):
        route = self.proxy(via) if via else None
        rows = self.store.prepare(proposed, previous, refresh_ids=refresh_ids, proxy_route=route)
        quotas = self.store.take_quotas()
        profiles = self.store.profiles(rows)
        if self.cancel.is_set():
            raise CancelledError
        if all(self.profiles.get(g) == path for g, path in profiles.items()):
            catalog = {g: self.catalog[g] for g in profiles}
        else:
            try:
                catalog = self.preview(profiles)
                if any(not catalog.get(g) for g in profiles):
                    raise RuntimeError("订阅中没有可用节点。")
            except RuntimeError as exc:
                # Captive portals and blocked hosts can return an HTML page with HTTP 200.
                if any(e["id"] in quotas and e["kind"] == "url" for e in rows):
                    raise DownloadError(str(exc)) from None
                raise
        for row in rows:
            if row["id"] in quotas:
                if row["name"] not in catalog:
                    raise ValueError("未找到已下载的节点文件。")
                row["updated_at"] = int(time.time())
        return PreparedSubscriptions(rows, profiles, catalog, quotas)

    def prepare(self, proposed, refresh_ids, via=None, *, previous=None):
        prior = self.entries if previous is None else previous
        if self.cancel.is_set():
            raise CancelledError
        try:
            return self._prepare(proposed, prior, refresh_ids, via)
        except DownloadError as direct:
            # An explicit proxy is a strict route. Never retry it via local networking.
            if via is not None or not self.nodes:
                raise
            names = "、".join(row["name"] for row in proposed if row["id"] in refresh_ids)
            label = f"订阅「{names}」" if names else "订阅"
            for choice in self.nodes:
                if self.cancel.is_set():
                    raise CancelledError
                try:
                    result = self._prepare(proposed, prior, refresh_ids, choice)
                except (ValueError, RuntimeError, OSError):
                    self.messages.append((label + "节点重试失败", choice))
                    continue
                self.messages.append((label + "节点重试成功", choice))
                return result
            raise DownloadError(f"{direct} 已尝试 {len(self.nodes)} 个已有节点，均未成功。") from None

    def automatic(self):
        staged = {}
        for entry in self.entries:
            if self.cancel.is_set():
                raise CancelledError
            try:
                staged[entry["id"]] = self.prepare([entry], (entry["id"],), previous=[entry])
            except CancelledError:
                raise
            except Exception as exc:
                # Include only the class, never the exception text or the subscription URL.
                self.messages.append((f"订阅「{entry['name']}」更新失败，保留旧列表 ({type(exc).__name__})", None))
        return staged

    def publish(self, routes, staged, system_choice):
        """Commit successful groups together, without reloading running proxy cores."""
        if self.cancel.is_set() or routes.entries is not self.entries:
            raise CancelledError
        keep = {s["choice"] for s in routes.states().values()}
        keep.add(system_choice)
        keep.discard(None)
        rows, catalog, quotas = list(self.entries), dict(self.catalog), {}
        changed = set()
        for i, entry in enumerate(self.entries):
            group = entry["name"]
            if entry["id"] not in staged:
                continue
            fresh, profiles, nodes, counters = staged[entry["id"]]
            if any(g == group and node not in nodes[group] for g, node in keep):
                self.messages.append((f"订阅「{group}」缺少已选节点，保留旧列表", None))
                continue
            if profiles[group] != self.profiles.get(group):
                changed.add(group)
            rows[i] = fresh[0]
            catalog[group] = nodes[group]
            quotas.update(counters)
        if quotas:
            profiles = self.store.profiles(rows)
            routes.store.save(rows)
            routes.entries, routes.profiles, routes.catalog = rows, profiles, catalog
        return quotas, changed
