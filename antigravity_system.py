"""System routing has its own listener, preference files and Windows ownership."""

from contextlib import ExitStack
from ipaddress import ip_address, ip_network
import json
import re
from time import monotonic

from antigravity_settings import atomic_write
from antigravity_winproxy import WinProxy, ProxyConflict, autostart_enabled, set_autostart


SYSTEM_PORT = 17896
MODES = {"rule": "规则", "global": "全局", "direct": "直连"}
DEFAULT_SETTINGS = {"mode": "rule", "domestic": True, "bypass": [], "auto_enable": False, "choice": None}


def normalize_domain(value):
    if isinstance(value, str):
        try:
            host = value.strip().removesuffix(".").encode("idna").decode("ascii").lower()
            parts = host.split(".")
            if (len(host) <= 253 and len(parts) >= 2 and not parts[-1].isdigit()
                    and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s) for s in parts)):
                return host
        except UnicodeError:
            pass
    raise ValueError("请填写有效域名，如 example.com，不要包含协议、端口、路径或通配符。")


def _flag(record, key, default):
    value = record.get(key, default)
    if not isinstance(value, bool):
        raise ValueError(f"{key} 必须是布尔值。")
    return value


def validate_rules(rules, apps):
    if not isinstance(rules, list):
        raise ValueError("规则文件应为列表。")
    result, seen = [], set()
    for n, rule in enumerate(rules, 1):
        if not isinstance(rule, dict):
            raise ValueError(f"第 {n} 条规则格式错误。")
        kind, target = rule.get("kind"), rule.get("target")
        if kind not in ("exact", "suffix"):
            raise ValueError(f"第 {n} 条规则的域名匹配方式无效。")
        if not isinstance(target, str) or target not in ("direct", "system", "reject") and target not in apps:
            raise ValueError(f"第 {n} 条规则的目标应用不存在。")
        host = normalize_domain(rule.get("domain"))
        if (kind, host) in seen:
            raise ValueError(f"第 {n} 条规则重复了同样的域名和匹配方式（{host}）。")
        seen.add((kind, host))
        item = dict(domain=host, kind=kind, target=target)
        for key, default in (("enabled", True), ("global", False), ("follow_off", True), ("fail_closed", True)):
            item[key] = _flag(rule, key, default)
        result.append(item)
    return result


def matching_rule(host, rules):
    """The first enabled configured domain match, independently of actual routing."""
    disabled = None
    for rule in rules:
        domain = rule["domain"]
        if host == domain or (rule["kind"] == "suffix" and host.endswith("." + domain)):
            if rule.get("enabled", True):
                return rule
            disabled = disabled or rule
    return disabled


def validate_settings(settings):
    if not isinstance(settings, dict) or settings.get("mode", "rule") not in MODES:
        raise ValueError("系统代理模式无效。")
    result = dict(DEFAULT_SETTINGS, mode=settings.get("mode", "rule"))
    for key in ("auto_enable", "domestic"):
        result[key] = _flag(settings, key, DEFAULT_SETTINGS[key])
    ref = settings.get("choice")
    if ref is not None and (not isinstance(ref, dict) or
                            not all(isinstance(ref.get(k), str) and ref[k] for k in ("subscription", "node"))):
        raise ValueError("系统节点配置无效。")
    result["choice"] = ref
    extra = settings.get("bypass", [])
    if not isinstance(extra, list):
        raise ValueError("内网例外应为列表。")
    hosts = []
    for name in extra:
        if not isinstance(name, str) or "%" in name:
            raise ValueError("内网例外请填写域名或 IP。")
        name = name.strip()
        if "/" in name:
            try:
                network = ip_network(name, strict=True)
                if network.prefixlen == 0:
                    raise ValueError
            except ValueError:
                raise ValueError("请填写正确的网段，例如 10.20.0.0/16。不能将所有地址排除。") from None
            value = str(network)
        else:
            try:
                value = str(ip_address(name))
            except ValueError:
                value = normalize_domain(name.removeprefix("*."))
        if value not in hosts:
            hosts.append(value)
    result["bypass"] = hosts
    return result


def _exceptions(settings):
    for host in settings["bypass"]:
        if "/" in host:
            # WinINet has no portable CIDR notation. Mihomo handles these.
            continue
        try:
            ip = ip_address(host)
        except ValueError:
            yield host
            yield "*." + host
        else:
            yield f"[{ip}]" if ip.version == 6 else host


def _load(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return default
    except (OSError, ValueError) as exc:
        raise ValueError(f"无法读取 {path.name}，请检查文件。") from exc


def _save(path, data):
    atomic_write(path, (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))


class SystemProxy:
    def __init__(self, data_dir, routes, journal):
        self.outbound = None
        self.routes, self.journal = routes, journal
        self.win = WinProxy(data_dir)
        self.settings_file = data_dir / "system-proxy.json"
        self.rules_file = data_dir / "rules.json"
        self.settings = dict(DEFAULT_SETTINGS)
        self.rules, self.core = [], None
        self.tun = None
        self.autostart = False
        self.error = ""
        self._next_check = 0

    def recover(self):
        if self.win.recover():
            self.log("已恢复上次异常退出前的 Windows 代理设置")

    def load(self):
        try:
            settings = validate_settings(_load(self.settings_file, {}))
            rules = validate_rules(_load(self.rules_file, []), self.routes.apps)
            self.autostart = autostart_enabled()
        except (ValueError, OSError, TypeError) as exc:
            self.error = f"系统代理配置未载入，请检查 system-proxy.json 和 rules.json 后重启。{exc}"
            raise ValueError(self.error) from exc
        self.settings, self.rules = settings, rules
        if self.settings["auto_enable"]:
            self.enable()

    def choice(self, settings):
        ref = settings["choice"]
        if ref:
            for item in self.routes.entries:
                if (item["id"] == ref["subscription"] and
                        ref["node"] in self.routes.catalog.get(item["name"], ())):
                    return item["name"], ref["node"]
        return None

    def snapshot(self):
        return dict(self.settings, enabled=self.core is not None, port=SYSTEM_PORT, autostart=self.autostart,
                    tun_enabled=self.tun is not None, choice=self.choice(self.settings), rules=self.rules, error=self.error)

    def log(self, message):
        self.journal.event("system", message, port=SYSTEM_PORT, choice=self.choice(self.settings))

    def _configure(self, core, settings, rules, *, processes=None):
        states = self.routes.states()
        choices = {key: state["choice"] for key, state in states.items()}
        choices["system"] = self.choice(settings)
        active = [r for r in rules if r["enabled"] and
                  (r["follow_off"] or r["target"] not in states or states[r["target"]]["enabled"])]
        if processes is None:
            from antigravity_tun_rules import collect_process_paths

            def skipped(client, message):
                self.journal.event(client, "系统代理未启用该应用的进程分流", port=SYSTEM_PORT, detail=message)

            apps = collect_process_paths(self.routes, on_error=skipped)
            core.configure(self.routes.profiles, settings, active, choices, system_apps=apps)
        else:
            core.configure(self.routes.profiles, settings, active, choices, tun_apps=processes)

    def _configure_tun(self, settings, rules):
        from antigravity_tun_rules import collect_process_paths
        self._configure(self.tun, settings, rules, processes=collect_process_paths(self.routes))

    def enable_tun(self, choice=None):
        from antigravity_tun_rules import collect_process_paths
        from antigravity_tun_session import TunSession
        if self.error:
            raise ValueError(self.error)
        if self.tun:
            return
        settings = self._with_choice(choice) if choice else self.settings
        if settings["mode"] != "direct" and not self.choice(settings):
            raise ValueError("请先选择系统代理与 TUN 共用的节点。")
        if self.win.conflict():
            raise RuntimeError("检测到其他系统代理或 PAC。请先关闭它，避免与 TUN 重复代理。")
        processes = collect_process_paths(self.routes)
        with ExitStack() as stack:
            adapter = self.outbound.acquire() if self.outbound else None
            tun = stack.enter_context(TunSession())
            if adapter:
                tun.adapter_id = adapter.key
            if self.win.conflict():
                raise RuntimeError("等待授权时系统代理发生了变化，已取消开启 TUN。")
            self._configure(tun, settings, self.rules, processes=processes)
            if settings != self.settings:
                if self.core:
                    self._configure(self.core, settings, self.rules)
                    stack.callback(self._configure, self.core, self.settings, self.rules)
                _save(self.settings_file, settings)
            self.tun, self.settings = tun, settings
            stack.pop_all()
        self.journal.event("tun", "已开启 · " + MODES[settings["mode"]], choice=self.choice(settings),
                           detail=("服务模式" if tun.service else "便携模式") + f" · 进程分流应用数={len(processes)}")

    def disable_tun(self):
        if self.tun:
            tun, self.tun = self.tun, None
            tun.__exit__(None, None, None)
            self.journal.event("tun", "已关闭虚拟网卡")
        return "TUN 已关闭，其他代理开关保持不变。"

    def enable(self, *, takeover=False, choice=None):
        from antigravity_system_core import SystemCore
        if self.error:
            raise ValueError(self.error)
        if self.core:
            return
        settings = self._with_choice(choice) if choice else self.settings
        if settings["mode"] != "direct" and not self.choice(settings):
            raise ValueError("请先给系统代理选择一个可用节点。")
        if not takeover and self.win.conflict():
            raise ProxyConflict("已有系统代理或 PAC，自动接管已暂停。")
        with ExitStack() as stack:
            candidate = SystemCore(profiles=self.routes.profiles, port=SYSTEM_PORT)
            if self.outbound and (adapter := self.outbound.acquire()):
                candidate.interface = adapter.name
            core = stack.enter_context(candidate)
            self._configure(core, settings, self.rules)
            self.win.enable(SYSTEM_PORT, list(_exceptions(settings)), takeover=takeover)
            stack.callback(self.win.disable)
            if settings != self.settings:
                if self.tun:
                    self._configure_tun(settings, self.rules)
                    stack.callback(self._configure_tun, self.settings, self.rules)
                _save(self.settings_file, settings)
            self.core, self.settings = core, settings
            stack.pop_all()
        self.log("已开启 · " + MODES[settings["mode"]])

    def disable(self, *, stop_on_error=False):
        if not self.core:
            return ""
        try:
            restored = self.win.disable()
        except Exception:
            if stop_on_error:
                # Preserve WinProxy's recovery file. A failed Windows settings
                # restore must not leave a listener using an unverified adapter.
                self.error = "物理网卡失效，Windows 代理未能恢复。请检查系统代理设置后重启 Anti.Wall。"
                self._close_core()
            raise
        self._close_core()
        info = "已恢复原 Windows 代理设置。" if restored else "Windows 代理设置已变更，保留外部设置。"
        self.log(info)
        return info

    def _close_core(self):
        core, self.core = self.core, None
        core.__exit__(None, None, None)

    def poll(self):
        if self.core is None and self.tun is None:
            return ""
        if monotonic() < self._next_check:
            return ""
        self._next_check = monotonic() + 2
        updates = []
        if self.core:
            if self.core.process.poll() is not None:
                updates.append("系统内核意外退出。" + self.disable())
            elif not self.win.owns():
                updates.append(self.disable())
        if self.tun:
            if not self.tun.healthy():
                updates.append("TUN 助手退出或路由失效。" + self.disable_tun())
            elif self.win.conflict():
                updates.append("检测到其他系统代理或 PAC。" + self.disable_tun())
        return " ".join(updates)

    def refresh(self):
        updates = []
        if self.tun:
            try:
                self._configure_tun(self.settings, self.rules)
                self.journal.event("tun", "已同步应用进程、节点和规则")
            except Exception as exc:
                updates.append(f"TUN 同步失败。{self.disable_tun()} {exc}")
        if self.core:
            try:
                self._configure(self.core, self.settings, self.rules)
            except Exception as exc:
                # Never continue silently with an obsolete app mapping.
                self.log("应用节点同步失败，关闭系统代理")
                updates.append(f"系统规则同步失败。{self.disable()} {exc}")
            else:
                self.log("已同步应用节点和规则")
        if (self.core or self.tun) and self.settings["mode"] != "direct" and not self.choice(self.settings):
            updates.append("原系统节点已失效，默认代理流量已阻断，请重新选择。")
        return " ".join(updates)

    def _with_choice(self, choice):
        if not choice or choice[1] not in self.routes.catalog.get(choice[0], ()):
            raise ValueError("请选择有效的系统代理节点。")
        return dict(self.settings, choice=self.routes.reference(choice))

    def add_domain_rule(self, host, client):
        host = normalize_domain(host)
        apps = self.routes.apps
        if client not in apps:
            raise ValueError("请选择应用列表中的目标应用。")
        raw = _load(self.rules_file, [])
        if validate_rules(raw, apps) != self.rules:
            raise ValueError("规则文件已在外部修改，请重启 Anti.Wall 载入最新规则。")
        if any(row.keys() - known.keys() for row, known in zip(raw, self.rules)):
            raise ValueError("规则文件含有未识别的字段，为避免丢失内容，未保存新规则。")
        if matching_rule(host, self.rules):
            raise ValueError("该域名已有匹配规则，请在「规则管理」中查看或修改。")
        position = next((i for i, rule in enumerate(self.rules) if rule["target"] not in apps), len(self.rules))
        rule = dict(domain=host, kind="exact", target=client)
        return self.update("save_rules", self.rules[:position] + [rule] + self.rules[position:])

    def update(self, command, value):
        if self.error:
            raise ValueError(self.error)
        settings, rules, startup = self.settings, self.rules, self.autostart
        if command == "save_rules":
            rules = validate_rules(value, self.routes.apps)
            message = f"已保存 {len(rules)} 条系统分流规则。"
        elif command == "system_options":
            startup = _flag(value, "autostart", startup)
            settings = validate_settings(dict(settings, **{k: value[k] for k in ("bypass", "domestic", "auto_enable")}))
            message = "系统代理选项已保存。"
        elif command == "system_apply":
            settings = self._with_choice(value)
            message = "系统代理节点已保存。"
        elif command == "system_mode":
            settings = validate_settings(dict(settings, mode=value))
            message = "系统代理模式已设为" + MODES[value] + "。"
        else:
            raise ValueError("未知系统代理操作。")
        if (self.core or self.tun) and settings["mode"] != "direct" and not self.choice(settings) and command == "system_mode":
            raise ValueError("请先选择系统节点。")
        with ExitStack() as rollback:
            if self.tun:
                self._configure_tun(settings, rules)
                rollback.callback(self._configure_tun, self.settings, self.rules)
            if self.core:
                self._configure(self.core, settings, rules)
                rollback.callback(self._configure, self.core, self.settings, self.rules)
                if settings["bypass"] != self.settings["bypass"]:
                    self.win.enable(SYSTEM_PORT, list(_exceptions(settings)))
                    rollback.callback(self.win.enable, SYSTEM_PORT, list(_exceptions(self.settings)))
            if startup != self.autostart:
                set_autostart(startup)
                rollback.callback(set_autostart, self.autostart)
            if command == "save_rules":
                _save(self.rules_file, rules)
            else:
                _save(self.settings_file, settings)
            self.settings, self.rules, self.autostart = settings, rules, startup
            rollback.pop_all()
        self.log(message)
        return message
