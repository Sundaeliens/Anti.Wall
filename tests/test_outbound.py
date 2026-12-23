"""Adapter selection and generated plans only. Do not change any Windows routes."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from antigravity_node_core import DedicatedCore
from antigravity_outbound import Adapter, DEFAULT_OUTBOUND, Outbound, adapters, resolve_adapter
from antigravity_system_core import SystemCore
from antigravity_tun_core import TunCore
from antigravity_tun_session import TunSession
from antigravity_tun_status import DEVICE


LAN = Adapter("a" * 32, "以太网 2", 8)
WIFI = Adapter("b" * 32, "WLAN", 9)


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.device = Outbound(self.root)
        self.listing = self.enterContext(patch("antigravity_outbound.adapters", return_value=([LAN, WIFI], ())))
        self.clock = self.enterContext(patch("antigravity_outbound.time.monotonic", return_value=10))

    def test_off_by_default_virtual_warning_deduplicated_and_no_binding(self):
        self.assertIsNone(self.device.acquire())
        self.listing.assert_not_called()
        self.listing.return_value = ([LAN], ("test tun",))
        message, stop = self.device.poll(True)
        self.assertIn("二次代理", message)
        self.assertFalse(stop)
        self.clock.return_value += 11
        self.assertEqual(self.device.poll(True), ("", False))
        self.assertFalse(self.device.path.exists())

    def test_auto_never_switches_while_running_or_when_probing(self):
        self.device.save(dict(DEFAULT_OUTBOUND, enabled=True), running=False)
        self.assertEqual(self.device.acquire(temporary=True), LAN)
        self.assertIsNone(self.device.bound)
        self.assertEqual(self.device.acquire(), LAN)
        self.listing.return_value = ([WIFI, LAN], ())
        self.assertEqual(self.device.acquire(), LAN)
        self.assertEqual(self.device.acquire(temporary=True), LAN)
        self.listing.return_value = ([WIFI], ())
        self.assertTrue(self.device.poll(True)[1])
        with self.assertRaises(ValueError):
            self.device.acquire()
        self.device.poll(False)
        self.assertEqual(self.device.acquire(), WIFI)

    def test_saved_guid_and_failed_checks_are_not_implicit_fallbacks(self):
        options = dict(DEFAULT_OUTBOUND, enabled=True, adapter=WIFI.key, stop_on_loss=False)
        self.device.save(options, running=False)
        device = Outbound(self.root)
        self.assertEqual(device.acquire(), WIFI)
        with self.assertRaisesRegex(ValueError, "先关闭"):
            device.save(dict(options, adapter=LAN.key), running=True)
        self.listing.return_value = ([LAN, Adapter(WIFI.key, "WLAN2", 9)], ())
        self.assertIn("保留原绑定", device.poll(True)[0])
        with self.assertRaisesRegex(ValueError, "变更"):
            device.acquire()
        self.listing.side_effect = OSError()
        self.clock.return_value += 8
        self.assertFalse(device.poll(True)[1])
        self.assertEqual(device.bound, WIFI)
        self.assertEqual(Outbound(self.root).options, options)

    def test_corrupt_configuration_requires_explicit_resave(self):
        self.device.path.write_bytes(b"{")
        device = Outbound(self.root)
        with self.assertRaisesRegex(ValueError, "重新保存"):
            device.acquire(temporary=True)
        device.save(DEFAULT_OUTBOUND, running=False)
        self.assertIsNone(device.acquire())
        for key in ("vEthernet", None, "E" * 32, b"abc"):
            with self.assertRaises(ValueError):
                resolve_adapter(key)

    def test_only_hardware_with_external_routes_is_offered(self):
        def row(index, alias, flags=1, state=1):
            return SimpleNamespace(index=index, flags=flags, kind=6, alias=alias, description=alias,
                                   guid=bytes([index]) * 16, media_state=state)
        rows = [row(1, "Ethernet"), row(2, "VPN", 0), row(3, DEVICE, 0),
                row(4, "unrouted"), row(5, "cable out", state=2), row(6, "WLAN")]
        routes = {(n, 4) for n in (1, 2, 3, 5, 6)}
        with patch("antigravity_outbound._snapshot", return_value=(rows, routes)), \
                patch("antigravity_outbound._preferred", return_value=6):
            physical, virtual = adapters()
        self.assertEqual([a.name for a in physical], ["WLAN", "Ethernet"])
        self.assertEqual(virtual, ("VPN",))

    def test_dedicated_system_and_tun_change_only_provider_outbound(self):
        profiles = {"a": "nodes-a.yaml", "b": "nodes-b.yaml"}
        for cls in (DedicatedCore, SystemCore, TunCore):
            with self.subTest(cls=cls):
                core = cls(profiles=profiles)
                core.control_port = 12345
                original = json.loads(core._config(profiles))
                core.interface = LAN.name
                bound = json.loads(core._config(profiles))
                for provider in bound["proxy-providers"].values():
                    self.assertEqual(provider["override"].pop("interface-name"), LAN.name)
                self.assertEqual(original, bound)

    def test_tun_request_transports_guid_and_never_arbitrary_interface_name(self):
        session = TunSession()
        session.image = self.root / "internal.exe"
        session._call = Mock()
        session.adapter_id = LAN.key
        session.configure({}, {}, [], {}, tun_apps=[])
        self.assertEqual(session._call.call_args.kwargs["outbound_adapter"], LAN.key)
        self.assertNotIn(LAN.name, str(session._call.call_args))
        session.adapter_id = ""
        session.configure({}, {}, [], {}, tun_apps=[])
        self.assertNotIn("outbound_adapter", session._call.call_args.kwargs)
