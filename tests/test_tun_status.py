"""Test network preflight against synthetic IP Helper tables, without installing a TUN."""

import ctypes as ct
import ipaddress
import os
import socket
import unittest
from unittest.mock import Mock, patch

import antigravity_tun_status as status


def adapter(name, description="", kind=53, flags=0, online=True):
    return status._Interface(index=9, alias=name, description=description, kind=kind,
                             flags=flags, oper_status=1 if online else 2)


def route(value, index=9, lifetime=0xffffffff):
    net = ipaddress.ip_network(value)
    row = status._Route(index=index, prefix=net.prefixlen, lifetime=lifetime)
    if net.version == 4:
        row.destination.family = socket.AF_INET
        row.destination.address4_or_flow[:] = net.network_address.packed
    else:
        row.destination.family = socket.AF_INET6
        row.destination.address6[:] = net.network_address.packed
    return row


def network(interface, entry):
    # Keep strongly referenced table buffers alive until FreeMibTable.
    interfaces, routes = status._Interfaces(count=1), status._Routes(count=1)
    interfaces.rows[0] = interface
    routes.rows[0] = entry

    def fill(table, output):
        ct.cast(output, ct.POINTER(ct.POINTER(type(table))))[0] = ct.pointer(table)
        return 0

    api = Mock()
    api.GetIfTable2.side_effect = lambda out: fill(interfaces, out)
    api.GetIpForwardTable2.side_effect = lambda family, out: fill(routes, out)
    return api


class TunStatusTests(unittest.TestCase):
    def test_ignores_hardware_loopback_filters_and_system_virtual_adapters(self):
        for nic in (adapter("Mihomo", "Realtek", 6, flags=1), adapter("Meta", kind=24),
                    adapter("Wintun", flags=2), adapter("vEthernet", "Hyper-V Virtual Ethernet", 6),
                    adapter("Teredo Tunneling Pseudo-Interface", kind=131), adapter("6to4 Adapter", kind=131),
                    adapter("Ethernet", "VMware Virtual Ethernet", 6), adapter("Wi-Fi", kind=71),
                    adapter("ISP", "WAN Miniport (PPPOE)", kind=23),
                    adapter("Mihomo", online=False)):
            with self.subTest(name=nic.alias):
                api = network(nic, route("0.0.0.0/0"))
                with patch.object(status, "_ip_helper", return_value=api):
                    status.check_conflicts()
                self.assertEqual(api.FreeMibTable.call_count, 2)

    def test_running_tun_blocks_second_adapter_during_route_startup(self):
        for nic in (adapter("Clash"), adapter("Meta"), adapter("Mihomo"), adapter(status.DEVICE),
                    adapter("Ethernet 2", "Wintun Userspace Tunnel")):
            with self.subTest(name=nic.alias), patch.object(status, "_snapshot", return_value=([nic], set())):
                with self.assertRaisesRegex(RuntimeError, nic.alias):
                    status.check_conflicts()

    def test_only_vpns_with_broad_routes_conflict(self):
        for nic in (adapter("Company VPN", kind=6), adapter("remote", "WireGuard", kind=6),
                    adapter("remote", "WAN Miniport (IKEv2)", kind=23),
                    adapter("remote", kind=53), adapter("remote", kind=131)):
            with self.subTest(name=nic.alias), patch.object(status, "_snapshot") as snapshot:
                snapshot.return_value = [nic], {(15, 4)}
                status.check_conflicts()
                snapshot.return_value = [nic], {(9, 4)}
                with self.assertRaises(RuntimeError):
                    status.check_conflicts()
                snapshot.return_value = [nic], {(9, 6)}
                with self.assertRaises(RuntimeError):
                    status.check_conflicts()

    def test_split_defaults_and_private_bypasses(self):
        rows = [route("0.0.0.0/1"), route("128.0.0.0/2"), route("2000::/3"),
                route("10.0.0.0/8", index=12), route("fe80::/64", index=12),
                route("0.0.0.0/0", index=17, lifetime=0)]
        self.assertEqual(set(status._broad_routes(rows)), {(9, 4), (9, 6)})
        self.assertEqual(set(status._broad_routes([route("0.0.0.0/2")] * 3)), set())
        self.assertEqual(set(status._broad_routes([route("::/0")])), {(9, 6)})

    def test_ready_requires_correct_online_adapter_and_internet_ipv4_routes(self):
        for nic, entry, expected in (
                (adapter(status.DEVICE), route("0.0.0.0/0"), True),
                (adapter(status.DEVICE.lower()), route("0.0.0.0/0"), True),
                (adapter(status.DEVICE, online=False), route("0.0.0.0/0"), False),
                (adapter(status.DEVICE), route("0.0.0.0/0", index=8), False),
                (adapter(status.DEVICE), route("::/0"), False),
                (adapter(status.DEVICE), route("198.18.0.0/30"), False),
                (adapter("Other"), route("0.0.0.0/0"), False)):
            api = network(nic, entry)
            with self.subTest(adapter=nic.alias), patch.object(status, "_ip_helper", return_value=api):
                self.assertEqual(status.tun_ready(), expected)
            self.assertEqual(api.FreeMibTable.call_count, 2)

    def test_windows_failure_and_invalid_prefix_do_not_claim_success(self):
        with patch.object(status, "_ip_helper", side_effect=OSError):
            with self.assertRaisesRegex(RuntimeError, "路由失败"):
                status.check_conflicts()
            self.assertFalse(status.tun_ready())
        row = route("0.0.0.0/0")
        row.prefix = 35
        api = network(adapter(status.DEVICE), row)
        with patch.object(status, "_ip_helper", return_value=api):
            self.assertFalse(status.tun_ready())
        self.assertEqual(api.FreeMibTable.call_count, 2)

    @unittest.skipUnless(os.name == "nt", "Windows ABI")
    def test_ip_helper_table_layout(self):
        self.assertEqual(ct.sizeof(status._Interface), 1352)
        self.assertEqual(ct.sizeof(status._Route), 104)
        self.assertEqual(status._Interfaces.rows.offset, 8)
        self.assertEqual(status._Routes.rows.offset, 8)
