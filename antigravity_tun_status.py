"""Read-only Windows IP Helper checks for the optional Anti.Wall TUN."""

from collections import defaultdict
from contextlib import contextmanager
import ctypes as ct
from ctypes import wintypes as wt
from functools import lru_cache
import ipaddress
import os
import re
import socket


DEVICE = "AntiWallTun"
_PUBLIC_V6 = ipaddress.ip_network("2000::/3")


# netioapi.h. Keep each complete row's native alignment and stride, including
# the unused counters. Table2 has padding between NumEntries and the first row.
class _Interface(ct.Structure):  # MIB_IF_ROW2
    _fields_ = [
        ("luid", ct.c_uint64), ("index", wt.ULONG), ("guid", ct.c_ubyte * 16),
        ("alias", wt.WCHAR * 257), ("description", wt.WCHAR * 257),
        ("address_length", wt.ULONG), ("addresses", ct.c_ubyte * 64),
        ("mtu", wt.ULONG), ("kind", wt.ULONG), ("tunnel_type", wt.ULONG),
        ("media_access_direction", wt.ULONG * 4), ("flags", ct.c_ubyte),
        ("oper_status", wt.ULONG), ("admin_status", wt.ULONG), ("media_state", wt.ULONG),
        ("network_guid", ct.c_ubyte * 16), ("connection_type", wt.ULONG),
        ("speeds_and_counters", ct.c_uint64 * 20),
    ]


class _SocketAddress(ct.Structure):  # SOCKADDR_INET
    _fields_ = [("family", wt.USHORT), ("port", wt.USHORT), ("address4_or_flow", ct.c_ubyte * 4),
                ("address6", ct.c_ubyte * 16), ("scope", wt.ULONG)]


class _Route(ct.Structure):  # MIB_IPFORWARD_ROW2
    _fields_ = [
        ("luid", ct.c_uint64), ("index", wt.ULONG),
        ("destination", _SocketAddress), ("prefix", ct.c_ubyte),
        ("next_hop", _SocketAddress), ("site_prefix", ct.c_ubyte),
        ("lifetime", wt.ULONG), ("preferred", wt.ULONG), ("metric", wt.ULONG),
        ("protocol", wt.ULONG), ("loopback", ct.c_ubyte), ("other_flags", ct.c_ubyte * 3),
        ("age", wt.ULONG), ("origin", wt.ULONG),
    ]


class _Interfaces(ct.Structure):
    _fields_ = [("count", wt.ULONG), ("rows", _Interface * 1)]


class _Routes(ct.Structure):
    _fields_ = [("count", wt.ULONG), ("rows", _Route * 1)]


@lru_cache(maxsize=1)
def _ip_helper():
    if os.name != "nt":
        raise OSError("需要 Windows。")
    api = ct.WinDLL("iphlpapi")
    api.GetIfTable2.argtypes = [ct.POINTER(ct.POINTER(_Interfaces))]
    api.GetIpForwardTable2.argtypes = [wt.USHORT, ct.POINTER(ct.POINTER(_Routes))]
    api.GetIfTable2.restype = api.GetIpForwardTable2.restype = wt.ULONG
    api.FreeMibTable.argtypes, api.FreeMibTable.restype = [ct.c_void_p], None
    return api


@contextmanager
def _table(api, query, table_type, row_type, *args):
    result = ct.POINTER(table_type)()
    code = query(*args, ct.byref(result))
    if code:
        raise ct.WinError(code)
    if not result:
        raise OSError("Windows 未返回网络信息。")
    try:
        table = result.contents
        yield (row_type * table.count).from_address(ct.addressof(table.rows))
    finally:
        api.FreeMibTable(result)


def _broad_routes(routes):
    """Select internet routes, excluding link-local or adapter-only addresses.

    VPNs can install a default, two half-defaults, or many smaller prefixes
    when private networks are bypassed. Count non-overlapping address space.
    """
    groups = defaultdict(list)
    for row in routes:
        if row.loopback or not row.lifetime:
            continue
        addr = row.destination
        if addr.family == socket.AF_INET:
            ip = ipaddress.IPv4Address(bytes(addr.address4_or_flow))
        elif addr.family == socket.AF_INET6:
            ip = ipaddress.IPv6Address(bytes(addr.address6))
        else:
            continue
        net = ipaddress.ip_network((ip, row.prefix), strict=False)
        groups[row.index, ip.version].append(net)
    for (index, version), entries in groups.items():
        # Public IPv6 unicast currently occupies 2000::/3.
        if version == 6:
            entries = [_PUBLIC_V6 if n.supernet_of(_PUBLIC_V6) else n
                       for n in entries if n.overlaps(_PUBLIC_V6)]
        space = sum(n.num_addresses for n in ipaddress.collapse_addresses(entries))
        if space >= (2**31 if version == 4 else _PUBLIC_V6.num_addresses // 2):
            yield index, version


def _snapshot():
    api = _ip_helper()
    with _table(api, api.GetIfTable2, _Interfaces, _Interface) as rows:
        # Do not keep ctypes references to the IP Helper buffer after freeing it.
        active = [_Interface.from_buffer_copy(row) for row in rows
                  if row.oper_status == 1 and not (row.flags & 2)]  # Up, not an NDIS filter
    with _table(api, api.GetIpForwardTable2, _Routes, _Route, socket.AF_UNSPEC) as rows:
        routes = set(_broad_routes(rows))
    return active, routes


def _virtual(adapter):
    if adapter.flags & 1 or adapter.kind == 24:  # HardwareInterface or software loopback
        return False
    return not re.search(r"hyper-v|teredo|6to4|isatap|vmware|virtualbox",
                         adapter.description + " " + adapter.alias, re.I)


def check_conflicts():
    """Refuse to stack TUN over a running tunnel, without changing its state."""
    try:
        adapters, routes = _snapshot()
    except (OSError, AttributeError, ValueError) as exc:
        raise RuntimeError("读取 Windows 网卡或路由失败，已取消开启 TUN。") from exc
    routed = {index for index, _ in routes}
    for adapter in adapters:
        if not _virtual(adapter):
            continue
        name = adapter.alias or adapter.description
        text = adapter.alias + " " + adapter.description
        known = (name.casefold() in (DEVICE.casefold(), "meta") or
                 re.search(r"clash|mihomo|wintun|sing-box", text, re.I))
        vpn = (adapter.kind in (53, 131) or
               re.search(r"vpn|wireguard|tap-windows|tailscale|anyconnect|globalprotect|tunnel|隧道"
                         r"|ikev2|l2tp|pptp|sstp|cloudflare warp|\btun\d*\b", text, re.I))
        if known or (vpn and adapter.index in routed):
            raise RuntimeError(f"检测到已开启的虚拟网卡「{name}」。请先关闭对应的 TUN 或 VPN，再开启 Anti.Wall TUN。")


def tun_ready():
    """An adapter can appear before its IPv4 routes are installed."""
    try:
        adapters, routes = _snapshot()
    except (OSError, AttributeError, ValueError):
        return False
    return any(a.alias.casefold() == DEVICE.casefold() and _virtual(a) and (a.index, 4) in routes
               for a in adapters)
