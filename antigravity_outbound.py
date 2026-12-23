"""Optional per-node Windows network interface binding. No route table writes."""

import ctypes
from dataclasses import dataclass
import json
from pathlib import Path
import re
import socket
import time

from antigravity_settings import atomic_write
from antigravity_tun_status import DEVICE, _ip_helper, _snapshot, _virtual


DEFAULT_OUTBOUND = dict(enabled=False, adapter="", detect_virtual=True, stop_on_loss=True)


@dataclass(frozen=True)
class Adapter:
    key: str
    name: str
    index: int


def _preferred():
    # Local routing-table lookup only. No DNS or packets are sent.
    result = ctypes.c_ulong()
    address = int.from_bytes(socket.inet_aton("192.0.2.1"), "little")
    if not _ip_helper().GetBestInterface(ctypes.c_ulong(address), ctypes.byref(result)):
        return result.value


def adapters():
    rows, routes = _snapshot()
    preferred = _preferred()
    physical, virtual = [], []
    for row in rows:
        if not any(idx == row.index for idx, _ in routes):
            continue
        if row.flags & 1 and row.kind not in (24, 53, 131) and row.media_state != 2:
            physical.append(Adapter(bytes(row.guid).hex(), row.alias, row.index))
        elif _virtual(row) and row.alias.casefold() != DEVICE.casefold():
            virtual.append(row.alias)
    physical.sort(key=lambda a: (a.index != preferred, (a.index, 4) not in routes, a.index))
    return physical, tuple(sorted(virtual))


def resolve_adapter(key, physical=None):
    if not isinstance(key, str) or (key and not re.fullmatch("[0-9a-f]{32}", key)):
        raise ValueError("物理网卡标识无效。")
    if physical is None:
        physical = adapters()[0]
    for row in physical:
        if not key or row.key == key:
            return row
    raise ValueError("所选物理网卡不可用或没有外网路由，请在「设置 → 网络出口」重新选择。")


def validate_outbound(raw):
    if (not isinstance(raw, dict) or set(raw) != DEFAULT_OUTBOUND.keys()
            or any(type(raw[k]) is not type(v) for k, v in DEFAULT_OUTBOUND.items())
            or (raw["adapter"] and not re.fullmatch("[0-9a-f]{32}", raw["adapter"]))):
        raise ValueError("网络出口设置无效。")
    return dict(raw)


class Outbound:
    """Pin auto selection for the lifetime of the active listeners, even on Wi-Fi changes."""

    def __init__(self, directory):
        self.path = Path(directory) / "outbound.json"
        self.options = DEFAULT_OUTBOUND.copy()
        self.error = ""
        self.bound = None
        self.next_poll = 0
        self.warning = ""
        try:
            self.options = validate_outbound(json.loads(self.path.read_text(encoding="utf-8-sig")))
        except FileNotFoundError:
            pass
        except (ValueError, OSError):
            self.error = "无法读取网络出口设置，代理已暂停。请在「设置 → 网络出口」重新保存。"

    def save(self, raw, *, running):
        new = validate_outbound(raw)
        if running and (new["enabled"], new["adapter"]) != (self.options["enabled"], self.options["adapter"]):
            raise ValueError("更换网络出口前请先关闭应用代理、系统代理和 TUN，等待测速及下载完成。")
        if new["enabled"]:
            resolve_adapter(new["adapter"])
        atomic_write(self.path, json.dumps(new, indent=2).encode("utf-8"))
        self.options, self.error, self.next_poll = new, "", 0
        if not running:
            self.bound = None

    def acquire(self, *, temporary=False):
        if self.error:
            raise ValueError(self.error)
        if not self.options["enabled"]:
            return None
        bound = self.bound
        chosen = resolve_adapter(bound.key if bound else self.options["adapter"])
        if bound and chosen != bound:
            raise ValueError("原物理网卡已变更，不会自动换用其他出口。")
        if not temporary:
            self.bound = chosen
        return chosen

    def poll(self, running):
        if not running:
            self.bound, self.warning, self.next_poll = None, "", 0
            return "", False
        now = time.monotonic()
        if now < self.next_poll or not (self.bound or self.options["detect_virtual"]):
            return "", False
        self.next_poll = now + 5
        try:
            physical, other = adapters()
        except (OSError, ValueError, AttributeError):
            physical, other = [], ()
            warning = "暂时无法确认网络出口。"
        else:
            warning = ""
        lost = self.bound is not None and self.bound not in physical
        stop = bool(lost and self.options["stop_on_loss"])
        if lost:
            warning = ("物理网卡已失效，正在停止代理。" if stop else "物理网卡已失效，保留原绑定，未切换出口。")
        elif self.options["detect_virtual"] and other:
            warning = "检测到其他虚拟网卡，" + ("已指定物理网卡，建议核对实际出口。" if self.bound else
                                        "可能发生二次代理，可在「设置 → 网络出口」选择物理网卡。")
        if self.warning == warning and not stop:
            return "", False
        self.warning = warning
        return warning, stop
