"""Own each client's loopback listener and persist its selected subscription/node."""

import json
from contextlib import contextmanager, ExitStack
from functools import wraps
from pathlib import Path
import re
import socket
from threading import RLock
from uuid import uuid4

from antigravity_clients import CLIENT_NAMES, app_running
from antigravity_node_core import DedicatedCore
from antigravity_settings import atomic_write, configured_app_path, executable_path
from antigravity_subscription_update import SubscriptionBatch


CLIENT_PORTS = {"claude": 17898, "codex": 17899, "antigravity": 17897}
FIRST_CUSTOM_PORT = 17900


def groups_for_node(catalog, node):
    return [name for name, nodes in catalog.items() if node in nodes]


def _serialized(operation):
    @wraps(operation)
    def call(self, *args, **kwargs):
        with self._lock:
            return operation(self, *args, **kwargs)
    return call


class NodeSwitchError(RuntimeError):
    """A safe, verified rollback outcome for both the UI and the journal."""


class ClientRoutes:
    def __init__(self, store, ports=None):
        self.store = store
        self._preset_ports = dict(CLIENT_PORTS if ports is None else ports)
        self._lock = RLock()
        self.entries = []
        self.profiles = {}
        self.catalog = {}
        self.cores = {}
        self.outbound = None
        self.isolated = set()
        self.prefs = {}
        self.prefs_path = store.data_dir / "client-nodes.json"
        self._prefs_loaded = False

    def load(self, legacy=None):
        had_prefs = self._load_prefs()
        self.entries = self.store.load()
        self.profiles = self.store.profiles(self.entries)
        self.catalog = self.read_catalog(self.profiles)
        if legacy and not had_prefs:
            group, node = legacy
            if group is None:
                # Old string-only selections don't identify a subscription.
                matches = groups_for_node(self.catalog, node)
                if len(matches) != 1:
                    return
                group = matches[0]
            if node in self.catalog.get(group, ()):
                self.remember("antigravity", (group, node))

    def _load_prefs(self):
        self._prefs_loaded = False
        try:
            prefs = json.loads(self.prefs_path.read_text(encoding="utf-8-sig"))
            if not isinstance(prefs, dict):
                raise ValueError
            custom = prefs.get("applications", {})
            if not isinstance(custom, dict):
                raise ValueError
            ports = set(self._preset_ports.values())
            for key, row in custom.items():
                if (not re.fullmatch(r"app-[0-9a-f]{32}", key) or not isinstance(row, dict)
                        or not isinstance(row.get("name"), str) or not row["name"].strip()
                        or row.get("launch_mode") not in ("env", "chromium")
                        or type(row.get("port")) is not int or not FIRST_CUSTOM_PORT <= row["port"] <= 65535
                        or row["port"] in ports):
                    raise ValueError
                executable_path(row.get("path"), self.store.data_dir.parent)
                ports.add(row["port"])
            cursor = prefs.get("next_app_port", FIRST_CUSTOM_PORT)
            if type(cursor) is not int or not FIRST_CUSTOM_PORT <= cursor <= 65536:
                raise ValueError
            self.prefs = prefs
        except FileNotFoundError:
            self.prefs = {}
            self._prefs_loaded = True
            return False
        except ValueError:
            raise ValueError("无法读取 client-nodes.json 中保存的应用或节点。") from None
        self._prefs_loaded = True
        return True

    @property
    def ports(self):
        ports = self._preset_ports.copy()
        ports.update({key: row["port"] for key, row in self.prefs.get("applications", {}).items()})
        return ports

    def app_path(self, client):
        if client in self._preset_ports:
            return configured_app_path(client)
        row = self.prefs.get("applications", {}).get(client)
        if row is None:
            raise ValueError("应用已移除。")
        return executable_path(row["path"], self.store.data_dir.parent)

    @property
    def apps(self):
        result = {}
        for key, port in self._preset_ports.items():
            try:
                path = self.app_path(key)
            except (ValueError, OSError, RuntimeError):
                path = None
            result[key] = dict(name=CLIENT_NAMES[key], path=str(path) if path else "", port=port,
                               kind="preset", launch_mode="chromium")
        for key, row in self.prefs.get("applications", {}).items():
            result[key] = dict(row, path=str(self.app_path(key)), kind="custom")
        return result

    def _custom_record(self, name, path, launch_mode, exclude=None):
        name = name.strip() if isinstance(name, str) else ""
        if not name or not name.isprintable():
            raise ValueError("请填写应用名称。")
        if launch_mode not in ("env", "chromium"):
            raise ValueError("请选择有效的启动方式。")
        exe = executable_path(str(path), self.store.data_dir.parent)
        if not exe.is_file():
            raise ValueError("找不到该应用，请选择已安装的 .exe 文件。")
        for key, app in self.apps.items():
            if key == exclude:
                continue
            if app["name"].casefold() == name.casefold():
                raise ValueError("应用名称已存在。")
            if app["path"]:
                other = Path(app["path"])
                try:
                    same = exe.samefile(other)
                except OSError:
                    same = exe == other
                if same:
                    raise ValueError(f"此程序已添加为 {app['name']}。")
        stored_path = exe
        if exe.is_relative_to(self.store.data_dir.parent):
            stored_path = exe.relative_to(self.store.data_dir.parent)
        return dict(name=name, path=str(stored_path), launch_mode=launch_mode)

    def _next_port(self):
        ports = self.ports
        first = max(FIRST_CUSTOM_PORT, self.prefs.get("next_app_port", FIRST_CUSTOM_PORT))
        for port in range(first, 65536):
            if port in ports.values():
                continue
            with socket.socket() as probe:
                try:
                    probe.bind(("127.0.0.1", port))
                    return port
                except OSError:
                    pass
        raise ValueError("没有可分配的应用代理端口。")

    def _save_prefs(self, prefs):
        if not self._prefs_loaded:
            raise ValueError("请先检查并修复 client-nodes.json，再重新启动 Anti.Wall。")
        if prefs != self.prefs or not self.prefs_path.exists():
            data = (json.dumps(prefs, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            atomic_write(self.prefs_path, data)
        self.prefs = prefs

    @_serialized
    def add_app(self, name, path, launch_mode="env"):
        row = self._custom_record(name, path, launch_mode)
        port = self._next_port()
        row["port"] = port
        key = "app-" + uuid4().hex
        custom = dict(self.prefs.get("applications", {}))
        custom[key] = row
        # A previously launched EXE can retain its port after removal. Never
        # reassign that port to a different app on subsequent additions.
        self._save_prefs(dict(self.prefs, applications=custom, next_app_port=port + 1))
        return key

    def _editable(self, client):
        if client not in self.prefs.get("applications", {}):
            raise ValueError("请选择自定义应用。")
        if client in self.cores:
            raise ValueError("请先关闭该应用的代理，再编辑或移除。")

    @_serialized
    def edit_app(self, client, name, path, launch_mode="env"):
        self._editable(client)
        row = self._custom_record(name, path, launch_mode, exclude=client)
        old_path = self.app_path(client)
        new_path = executable_path(row["path"], self.store.data_dir.parent)
        if old_path != new_path and app_running(client, old_path):
            raise ValueError("原程序仍在运行。请完全退出后再更换程序路径。")
        custom = dict(self.prefs["applications"])
        custom[client] = dict(row, port=custom[client]["port"])
        self._save_prefs(dict(self.prefs, applications=custom))

    @_serialized
    def remove_app(self, client):
        self._editable(client)
        custom = dict(self.prefs["applications"])
        del custom[client]
        prefs = dict(self.prefs, applications=custom)
        prefs.pop(client, None)
        self._save_prefs(prefs)

    def _name(self, client):
        if client in self._preset_ports:
            return CLIENT_NAMES[client]
        return self.prefs["applications"][client]["name"]

    @staticmethod
    def read_catalog(profiles):
        if not profiles:
            return {}
        # Let the installed engine parse exactly what it can route. No client
        # listener is needed while the user browses with all switches off.
        with DedicatedCore(profiles=profiles, port=0) as preview:
            return preview.catalog()

    def reference(self, choice):
        group, node = choice
        entry = next(entry for entry in self.entries if entry["name"] == group)
        return {"subscription": entry["id"], "node": node}

    def choice(self, client, entries=None, catalog=None):
        ref = self.prefs.get(client)
        if not isinstance(ref, dict):
            return None
        entries = self.entries if entries is None else entries
        catalog = self.catalog if catalog is None else catalog
        for entry in entries:
            name, node = entry["name"], ref.get("node")
            if entry["id"] == ref.get("subscription") and node in catalog.get(name, ()):
                return name, node
        return None

    def states(self):
        return {client: {"enabled": client in self.cores, "choice": self.choice(client), "port": port,
                         **({"isolated": True} if client in self.isolated else {})}
                for client, port in self.ports.items()}

    @_serialized
    def remember(self, client, choice):
        prefs = dict(self.prefs)
        prefs[client] = self.reference(choice)
        self._save_prefs(prefs)

    @_serialized
    def select(self, client, choice, *, enable=False):
        port = self.ports[client]
        choice = choice or self.choice(client)
        if not choice or choice[1] not in self.catalog.get(choice[0], ()):
            raise ValueError(f"请先为 {self._name(client)} 选择一个可用节点。")
        core = self.cores.get(client)
        previous = self.choice(client)
        if not enable and core is None:
            self.remember(client, choice)
            return
        if core is None:
            with ExitStack() as setup:
                core = DedicatedCore(profiles=self.profiles, port=port, client=client)
                if self.outbound and (adapter := self.outbound.acquire()):
                    core.interface = adapter.name
                core = setup.enter_context(core)
                core.choose(*choice)
                if core.selected() != choice or not core._owns_listener():
                    raise NodeSwitchError("开启后未能核实实际节点，已停止该应用代理。")
                self.remember(client, choice)
                self.cores[client] = core
                self.isolated.discard(client)
                setup.pop_all()
            return
        # Automatic updates leave active sockets on their original snapshot
        # until the user explicitly applies a node or restarts the listener.
        checkpoint = core.checkpoint()
        refresh = core.profiles != self.profiles
        try:
            if refresh:
                core.reload_profiles(self.profiles)
            core.choose(*choice)
            if core.selected() != choice or not core._owns_listener():
                raise RuntimeError("内核选择不一致。")
            self.remember(client, choice)
        except Exception as exc:
            try:
                core.restore_selection(checkpoint, previous, reload=refresh)
            except Exception as rollback:
                self.disable(client)
                raise NodeSwitchError("切换失败且无法核实原节点，已停止该应用代理。") from rollback
            raise NodeSwitchError("节点切换失败，已回滚并核实原节点。") from exc

    @_serialized
    def disable(self, client):
        core = self.cores.pop(client, None)
        if core is not None:
            core.__exit__(None, None, None)

    @_serialized
    def launch(self, client, *, protect_network=False):
        if client not in self.cores:
            raise ValueError(f"请先开启 {self._name(client)} 的代理。")
        if client in self._preset_ports:
            self.cores[client].launch(protect_network=protect_network)
        else:
            row = self.prefs["applications"][client]
            self.cores[client].launch(app_exe=self.app_path(client), launch_mode=row["launch_mode"], name=row["name"])

    def reap(self):
        exited = [client for client, core in self.cores.items() if core.process.poll() is not None]
        for client in exited:
            self.disable(client)
        return exited

    def close(self):
        with ExitStack() as cleanup:
            for client in list(self.cores):
                cleanup.callback(self.disable, client)

    @contextmanager
    def _download_route(self, choice):
        group, node = choice
        if node not in self.catalog.get(group, ()):
            raise ValueError("用于下载的节点已不可用，请重新选择。")
        temporary = DedicatedCore(profiles=self.profiles, port=0)
        if self.outbound and (adapter := self.outbound.acquire(temporary=True)):
            temporary.interface = adapter.name
        with temporary as proxy:
            proxy.choose(group, node)
            if proxy.selected() != (group, node) or not proxy._owns_listener():
                raise ValueError("无法核实用于查询的订阅节点。")
            yield proxy.port

    def save_subscriptions(self, proposed, refresh_ids, download_via=None):
        prepared = SubscriptionBatch(self).prepare(proposed, refresh_ids, download_via)
        return self.apply_subscriptions(prepared)

    def apply_subscriptions(self, prepared):
        after, profiles, catalog = prepared.entries, prepared.profiles, prepared.catalog
        names = {entry["id"]: entry["name"] for entry in after}
        renames = {entry["name"]: names[entry["id"]] for entry in self.entries
                   if entry["id"] in names and names[entry["id"]] != entry["name"]}
        removed = []
        reloaded = []
        try:
            for client, core in self.cores.items():
                selected = self.choice(client, after, catalog)
                if selected is None:
                    removed.append(client)
                    continue
                reloaded.append((client, core.checkpoint()))
                core.reload_profiles(profiles, rename=renames)
                core.choose(*selected)
                if core.selected() != selected or not core._owns_listener():
                    raise NodeSwitchError("订阅更新后的节点校验失败。")
            self.store.save(after)
        except Exception:
            stopped = []
            for client, checkpoint in reversed(reloaded):
                try:
                    core = self.cores[client]
                    core.restore_selection(checkpoint, self.choice(client), reload=True)
                except Exception:
                    self.disable(client)
                    stopped.append(self._name(client))
            if stopped:
                raise NodeSwitchError("订阅回滚无法核实原节点，已停止代理：" + "、".join(stopped))
            raise
        self.entries, self.profiles, self.catalog = after, profiles, catalog
        for client in removed:
            self.disable(client)
        return renames
