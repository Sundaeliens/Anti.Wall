"""Independent, loopback-only Mihomo listener for the Windows system proxy."""

import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sys
from urllib.parse import quote

from antigravity_clients import CLIENT_NAMES
from antigravity_node_core import DedicatedCore
from antigravity_tun_rules import process_rules


SYSTEM_PORT = 17896
_LAN = (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10",
)


def _domain(value):
    # Rule arguments are comma-delimited even inside JSON. Never interpolate a
    # URL, arbitrary rule text or unvalidated UI label into a routing directive.
    if not isinstance(value, str) or len(value) > 253 or not all(
            re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_-]{0,62}", part) for part in value.split(".")):
        raise ValueError("请检查系统代理规则中的域名。")
    return value.lower()


def _bypass_rules(extra):
    yield "DOMAIN-REGEX,^[a-zA-Z0-9_-]+$,DIRECT"
    for name in ("localhost", "local", "lan", "home.arpa"):
        yield f"DOMAIN-SUFFIX,{name},DIRECT"
    for subnet in _LAN:
        kind = "IP-CIDR6" if ":" in subnet else "IP-CIDR"
        yield f"{kind},{subnet},DIRECT,no-resolve"
    for value in extra:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            yield f"DOMAIN-SUFFIX,{_domain(value)},DIRECT"
        else:
            if "%" in value:
                raise ValueError("请填写不带区域标识的 IP 地址。")
            kind = "IP-CIDR6" if network.version == 6 else "IP-CIDR"
            yield f"{kind},{network},DIRECT,no-resolve"


def _selector_name(target):
    return "系统节点" if target == "system" else "跟随 " + CLIENT_NAMES.get(target, target)


def _plan(settings, rules, choices, keys, catalog, *, system_apps=None, tun_apps=None, internal_image=None):
    """Compile the policy into Mihomo rules and independent per-target selectors."""
    mode = settings["mode"]
    if mode == "direct" and tun_apps is None and not system_apps:
        return ["MATCH,DIRECT"], {}
    if mode not in ("rule", "global", "direct"):
        raise ValueError("请选择规则、全局或直连模式。")
    selectors = {}

    def select(target, fallback):
        choice = choices.get(target)
        if not choice or choice[1] not in catalog.get(choice[0], ()):
            return fallback
        if not re.fullmatch(r"[a-zA-Z0-9_-]+", target):
            raise ValueError("系统代理规则中的应用标识无效。")
        name = _selector_name(target)
        selectors[name] = keys[choice[0]] + " | " + choice[1]
        return name

    lines = list(_bypass_rules(settings.get("bypass", ())))
    if tun_apps is not None:
        # The unprivileged per-app and system cores must reach their upstream
        # endpoints without being sent through the default node a second time.
        if internal_image:
            literal = re.escape(str(internal_image)).replace(",", r"\x2c")
            lines.insert(0, f"PROCESS-PATH-REGEX,(?i)^{literal}$,DIRECT")
        lines.append("DST-PORT,53,DIRECT")
        lines.extend(process_rules(tun_apps, select, user_local=settings.get("_user_local")))
    if mode == "direct":
        rules, default = (), "DIRECT"
    else:
        default = select("system", "REJECT")
    for rule in rules:
        if not rule.get("enabled", True) or (mode == "global" and not rule.get("global")):
            continue
        kind = {"exact": "DOMAIN", "suffix": "DOMAIN-SUFFIX"}.get(rule["kind"])
        if not kind:
            raise ValueError("系统代理规则的匹配方式无效。")
        target = rule["target"]
        route = {"system": default, "direct": "DIRECT", "reject": "REJECT"}.get(target)
        if route is None:
            route = select(target, "REJECT" if rule.get("fail_closed", True) else default)
        lines.append(f"{kind},{_domain(rule['domain'])},{route}")
    if system_apps:
        # A helper can use the Windows proxy instead of its dedicated listener.
        # Keep explicit system-domain decisions ahead of this process fallback.
        lines.extend(process_rules(system_apps, select))
    if mode == "rule" and settings.get("domestic"):
        # Do not resolve every unmatched hostname through the local DNS server.
        lines.extend(("GEOSITE,CN,DIRECT", "GEOIP,CN,DIRECT,no-resolve"))
    lines.append("MATCH," + default)
    return lines, selectors


class SystemCore(DedicatedCore):
    """Route matching traffic through independent selectors on the system listener."""

    def __init__(self, *, profiles, port=SYSTEM_PORT):
        super().__init__(profiles=profiles, port=port, client="system")
        self._active = None

    def _config(self, routes, lines=None, selectors=()):
        config = json.loads(super()._config(routes))
        # The dedicated listener pins its group and bypasses rules. This one
        # must always evaluate rules, even when the UI mode says "global".
        del config["listeners"][0]["proxy"]
        config["find-process-mode"] = "strict"
        config["profile"] = {"store-selected": False}
        config["geo-auto-update"] = False
        # A damaged local database must not trigger Mihomo's automatic download.
        config["geox-url"] = {kind: "http://127.0.0.1:0/" for kind in ("geosite", "mmdb", "geoip")}
        if lines is not None:
            config["rules"] = lines
        groups = config["proxy-groups"]
        # Every selector starts on REJECT until its exact prefixed provider
        # node is verified. Never rely on provider order or a cached selection.
        for name in selectors:
            groups.append(dict(groups[0], name=name))
        return json.dumps(config, ensure_ascii=False)

    def _prepare_geo(self):
        for name in ("geosite.dat", "Country.mmdb"):
            dst = self.workdir / name
            if dst.is_file():
                continue
            src = self.core_source.parent / name
            if not getattr(sys, "frozen", False) and not src.is_file() and os.environ.get("APPDATA"):
                src = Path(os.environ["APPDATA"]) / "io.github.clash-verge-rev.clash-verge-rev" / name
            if not src.is_file():
                raise RuntimeError(f"缺少 {name}，请放到内核目录，或关闭国内直连。")
            try:
                shutil.copyfile(src, dst)
            except OSError:
                dst.unlink(missing_ok=True)
                raise

    def _chain_prefix(self, row):
        # Use the rule recorded on that live connection, even after a switch.
        # Never include arbitrary rule text, URL paths or request headers.
        kind = row.get("rule")
        if str(kind).lower().startswith("process"):
            return ["进程规则"]
        if kind in ("Domain", "DomainSuffix"):
            try:
                host = _domain(row.get("rulePayload"))
            except ValueError:
                return []
            return [("精确域名 " if kind == "Domain" else "域名后缀 ") + host]
        if kind in ("GeoIP", "GeoSite"):
            return ["国内直连"]
        if kind in ("IPCIDR", "IPCIDR6", "DomainRegex"):
            return ["内网例外"]
        return ["默认规则"] if kind == "Match" else []

    def _apply(self, payload, selectors, *, reload):
        if reload:
            self._request("PUT", "/configs?force=true", {"payload": payload}, timeout=10)
            if not self._owns_listener():
                raise RuntimeError("系统代理未能监听指定端口。")
        for name, node in selectors.items():
            path = "/proxies/" + quote(name, safe="")
            if self._request("GET", path)["now"] != node:
                self._request("PUT", path, {"name": node})
                if self._request("GET", path)["now"] != node:
                    raise RuntimeError("系统代理节点选择未生效。")

    def configure(self, profiles, settings, rules, choices, *, system_apps=None, tun_apps=None, internal_image=None):
        """Commit only after verification. A node-only switch preserves tunnels."""
        profiles = dict(profiles)
        files = self._snapshots(profiles)
        keys = {name: self._keys.get(name) or secrets.token_hex(12) for name in files}
        routes = {keys[name]: path for name, path in files.items()}
        if routes == self._running_routes:
            catalog = self.catalog()
        elif files:
            # Provider initialization happens after config parsing. Validate
            # changed subscription bytes without disturbing the active listener.
            with DedicatedCore(profiles=files, port=0, client="system") as preview:
                catalog = preview.catalog()
        else:
            catalog = {}
        lines, selectors = _plan(settings, rules, choices, keys, catalog, system_apps=system_apps,
                                 tun_apps=tun_apps, internal_image=internal_image)
        if settings["mode"] == "rule" and settings.get("domestic"):
            self._prepare_geo()
        payload = self._config(routes, lines, selectors)
        previous = self._active or (self._config(self._running_routes), {})
        reload = payload != previous[0]
        try:
            self._apply(payload, selectors, reload=reload)
        except Exception:
            try:
                self._apply(*previous, reload=reload)
            except Exception as exc:
                self._close_process()
                raise RuntimeError("系统代理回滚失败，已关闭系统代理内核。") from exc
            raise
        self._active = (payload, selectors)
        apps = tun_apps if tun_apps is not None else system_apps
        self._process_selectors = {_selector_name(app): app for app in (apps or {})}
        self._running_routes, self._keys = routes, keys
        self.profiles, self._files = profiles, files
