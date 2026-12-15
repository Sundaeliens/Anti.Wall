"""Mihomo TUN listener owned exclusively by the elevated, short-lived worker."""

import ipaddress
import json
import time

from antigravity_node_core import _open_read_only, _digest, core_dir
from antigravity_system_core import SystemCore, _LAN
from antigravity_tun_status import DEVICE, check_conflicts, tun_ready


def _excluded(bypass):
    nets = list(_LAN) + ["224.0.0.0/4", "255.255.255.255/32", "ff00::/8"]
    for item in bypass:
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError:
            continue
        nets.append(str(network))
    # Avoid duplicate routes when a custom exception is already inside a LAN.
    return [str(n) for v in (4, 6) for n in ipaddress.collapse_addresses(
        x for x in map(ipaddress.ip_network, nets) if x.version == v)]


def pinned_engine():
    from antigravity_guard_digest import TUN_CORE_SHA256
    image = _open_read_only(core_dir() / "mihomo.exe")
    try:
        if _digest(image).hex() != TUN_CORE_SHA256:
            raise RuntimeError("便携内核校验失败，请使用与本版本配套的 core 文件夹。")
        return image
    except BaseException:
        image.close()
        raise


class TunCore(SystemCore):
    def __init__(self, *, profiles):
        super().__init__(profiles=profiles, port=0)
        self.mounted = False
        self.exclude = _excluded([])

    def _config(self, routes, lines=None, selectors=()):
        data = json.loads(super()._config(routes, lines, selectors))
        # No second HTTP proxy. Only the authenticated loopback control socket
        # and the adapter itself belong to this instance.
        data["listeners"] = []
        data["ipv6"] = True
        data["find-process-mode"] = "always"
        data["tun"] = {
            "enable": self.mounted, "device": DEVICE, "stack": "mixed",
            "auto-route": True, "auto-detect-interface": True, "strict-route": False,
            "dns-mode": "disabled", "dns-hijack": [], "mtu": 1500,
            "inet6-address": ["fdfe:dcba:9876::1/126"],
            "route-exclude-address": self.exclude,
        }
        # Keep the machine's DNS configuration, including company resolvers.
        # Inspect visible hostnames only for routing. Do not replace the IP.
        data["sniffer"] = {
            "enable": True, "parse-pure-ip": True, "override-destination": False,
            "sniff": {"HTTP": {"ports": [80, 8080]}, "TLS": {"ports": [443, 8443]},
                      "QUIC": {"ports": [443, 8443]}},
        }
        return json.dumps(data, ensure_ascii=False)

    def _owns_listener(self):
        return self._owns_port(self.control_port)

    def _snapshots(self, profiles):
        snapshots = super()._snapshots(profiles)
        # The cache is content-addressed. Check the actual copies that the
        # elevated core will parse, not a separate read before copying them.
        for name, snapshot in snapshots.items():
            if snapshot.name != profiles[name].name:
                raise ValueError("TUN 订阅缓存内容已变化，请刷新订阅后重试。")
        return snapshots

    def _accept_connection(self, meta):
        return str(meta.get("type", "")).lower() == "tun"

    def _chain_prefix(self, row):
        if str(row.get("rule", "")).lower().startswith("process"):
            return ["进程规则"]
        return super()._chain_prefix(row)

    def _adapter(self):
        return self._request("GET", "/configs", timeout=2).get("tun", {})

    def _wait_ready(self):
        end = time.monotonic() + 7
        while time.monotonic() < end:
            current = self._adapter()
            if current.get("enable") and current.get("device") == DEVICE and tun_ready():
                return
            time.sleep(.2)
        raise RuntimeError("TUN 未建立有效网卡或路由，请检查其他 VPN、驱动及管理员权限。")

    def configure(self, profiles, settings, rules, choices, *, tun_apps, internal_image):
        exclusions = _excluded(settings["bypass"])
        old = self.exclude
        self.exclude = exclusions
        try:
            super().configure(profiles, settings, rules, choices,
                              tun_apps=tun_apps, internal_image=internal_image)
        except BaseException:
            self.exclude = old
            raise
        if self.mounted:
            self._wait_ready()

    def mount(self):
        if self.mounted or not self._active:
            raise RuntimeError("请先准备 TUN 规则。")
        check_conflicts()
        current = self._adapter()
        if (current.get("device") != DEVICE or current.get("dns-mode") != "disabled"
                or not current.get("auto-route") or not current.get("auto-detect-interface")):
            raise RuntimeError("当前内核未接受指定的 TUN 和 DNS 设置，未开启虚拟网卡。")
        # Verify every selector first. This is the only initial route takeover.
        self.mounted = True
        self._request("PATCH", "/configs", {"tun": {"enable": True}}, timeout=12)
        self._wait_ready()
        payload, groups = self._active
        data = json.loads(payload)
        data["tun"]["enable"] = True
        self._active = json.dumps(data, ensure_ascii=False), groups

    def __exit__(self, exc_type, exc, tb):
        try:
            if self.mounted and self.process and self.process.poll() is None:
                try:
                    self._request("PATCH", "/configs", {"tun": {"enable": False}}, timeout=5)
                except Exception:
                    pass  # Job close is still required even if control is down.
        finally:
            self.mounted = False
            super().__exit__(exc_type, exc, tb)
