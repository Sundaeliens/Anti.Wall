import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
from queue import Empty, Queue
from threading import Event, Thread
from time import perf_counter, time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from antigravity_brand import APP_NAME, APP_TITLE, ICON_PATH
from antigravity_app_list import AppEditor, AppList
from antigravity_settings import (config_dir, default_app_path, initialize_config,
                                  save_app_paths, stored_app_paths)
from antigravity_clients import CLIENT_NAMES
from antigravity_connection_watch import ConnectionWatch
from antigravity_diagnostics import DiagnosticJobs
from antigravity_diagnostic_view import DiagnosticView
from antigravity_network_protection import NetworkProtection
from antigravity_domains import DomainMonitor, history_path
from antigravity_domain_view import DomainView
from antigravity_firewall import close_guard_checks, warm_guard_checks
from antigravity_guard import ClientProtection
from antigravity_log_view import LogView
from antigravity_reconnect import AutoReconnect, RecoveryGate
from antigravity_route_log import LOG_FILENAME, RouteJournal
from antigravity_routes import CLIENT_PORTS, ClientRoutes, NodeSwitchError, groups_for_node
from antigravity_subscription_dialog import SubscriptionDialog
from antigravity_subscription_update import SubscriptionBatch, UpdateSchedule, save_schedule
from antigravity_system import DEFAULT_SETTINGS, SYSTEM_PORT, SystemProxy, ProxyConflict
from antigravity_system_panel import SystemPanel, SystemOptions
from antigravity_rules_dialog import RulesDialog
from antigravity_traffic import TrafficMonitor
from antigravity_traffic_panel import TrafficPanel
from antigravity_tray import TrayIcon, restore_existing, set_taskbar_identity
from antigravity_tun_session import TunHandshakeError
from antigravity_service_panel import ServicePanel
from antigravity_options_panel import OutboundPanel, QuotaPanel
from antigravity_outbound import Outbound
import antigravity_tun_service as tun_service


def choice_file():
    return config_dir() / "selected.json"


def read_choice():
    try:
        value = json.loads(choice_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if isinstance(value, str) and value:
        return None, value
    if isinstance(value, dict):
        group, node = value.get("group"), value.get("node")
        if isinstance(group, str) and group and isinstance(node, str) and node:
            return group, node
    return None


def initial_choice(catalog, group, node):
    if not catalog:
        return "", "", "当前没有可用订阅，点“管理订阅”即可添加。"
    default = next(iter(catalog))
    if group:
        if group not in catalog:
            return default, "", "找不到指定的订阅，请重新选择。"
        if node and node not in catalog[group]:
            return group, "", "此订阅中找不到指定的节点，请重新选择。"
        return group, node or "", ""
    if node:
        matches = groups_for_node(catalog, node)
        if len(matches) == 1:
            return matches[0], node, ""
        if matches:
            return default, "", "有多个订阅包含该节点，请手动选择订阅和节点。"
        return default, "", "找不到指定的节点，请重新选择。"
    return default, "", ""


def acquire_window_lock():
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
    kernel.CreateMutexW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    ctypes.set_last_error(0)
    handle = kernel.CreateMutexW(None, False, r"Local\AntigravityNodePicker.Window")
    error = ctypes.get_last_error()
    if not handle:
        raise ctypes.WinError(error)
    if error == 183:  # ERROR_ALREADY_EXISTS
        kernel.CloseHandle(handle)
        return None
    return lambda: kernel.CloseHandle(handle)


def probe_batch(profiles, events, choices, stopping, outbound=None):
    from antigravity_node_core import DedicatedCore

    def probe(choice):
        if stopping.is_set():
            return
        try:
            result = core.delay(*choice)
        except TimeoutError:
            result = "超时"
        except Exception:
            result = "失败"
        events.put(("latency", choice, result))

    if stopping.is_set():
        return
    try:
        # Probes use a temporary listener, so toggling any desktop's switch
        # during a batch cannot interrupt it or route probes through that app.
        temporary = DedicatedCore(profiles=profiles, port=0)
        if outbound and (adapter := outbound.acquire(temporary=True)):
            temporary.interface = adapter.name
        with temporary as core:
            with ThreadPoolExecutor(max_workers=6, thread_name_prefix="latency") as workers:
                for _ in workers.map(probe, choices):
                    pass
    except Exception as exc:
        for choice in choices:
            events.put(("latency", choice, "失败"))
        events.put(("failed", "probe", str(exc)))


def serve(commands, events):
    from antigravity_subscriptions import SubscriptionStore

    store = SubscriptionStore()
    routes = ClientRoutes(store)
    journal = RouteJournal(store.data_dir)
    traffic = TrafficMonitor(store)
    system = SystemProxy(store.data_dir, routes, journal)
    outbound = routes.outbound = system.outbound = Outbound(store.data_dir)
    reported_adapter = None
    traffic.routes = routes
    watch = ConnectionWatch()
    watch_paths = {}
    app_names = dict(CLIENT_NAMES)
    monitor_paths = {}
    domains = DomainMonitor(store.data_dir, app_names, lambda msg: events.put(("domain_health", msg)))
    journal.on_connection = domains.connection
    reported_routes = {}
    protection = ClientProtection(store.data_dir, journal)
    network = NetworkProtection(store.data_dir, journal)
    checks = DiagnosticJobs(commands, events)
    diagnostics_open, last_network = False, None
    reported_log_error = ""
    journal.event(None, "Anti.Wall 启动", detail=APP_TITLE)
    stopping = Event()
    batch = ThreadPoolExecutor(max_workers=1, thread_name_prefix="node-test")
    downloads = ThreadPoolExecutor(max_workers=1, thread_name_prefix="subscription")
    schedule = UpdateSchedule(store.data_dir, time())
    job = probe = None

    def app_snapshot():
        apps = routes.apps
        monitor_paths.clear()
        monitor_paths.update((key, app["path"]) for key, app in apps.items() if app.get("path"))
        app_names.clear()
        app_names.update((client, app["name"]) for client, app in apps.items())
        journal.set_app_names(dict(app_names, system="系统代理", tun="TUN 虚拟网卡"))
        return {client: dict(app) for client, app in apps.items()}

    def push_system(message="", done=False):
        events.put(("system_snapshot", system.snapshot(), message, done))

    def push_traffic():
        events.put(("traffic", traffic.snapshot(app_names)))

    def settle(clients=(), *, shared=False):
        # Take one last snapshot before the core clears its connection table.
        # Never delay an emergency isolation or launch a fresh quota request.
        targets = {c: routes.cores[c] for c in clients if c in routes.cores}
        if shared and system.core:
            targets["system"] = system.core
        if shared and system.tun:
            targets["tun"] = system.tun
        if targets:
            try:
                journal.poll(targets, final=True)
                traffic.poll(targets, routes.choice, final=True)
            except Exception as exc:
                journal.event(None, "切换前流量采样失败", detail=type(exc).__name__)

    def push_options(message=""):
        events.put(("options_snapshot", outbound.options, traffic.options,
                    outbound.bound.name if outbound.bound else "", message))

    def new_batch():
        return SubscriptionBatch(routes, system.choice(system.settings))

    def publish_updates(work, results):
        quotas, changed = work.publish(routes, results, system.choice(system.settings))
        updated, kept = len(quotas), len(work.entries) - len(quotas)
        notice = f"订阅自动更新完成，成功 {updated} 个"
        if kept:
            notice += f"，{kept} 个保留旧列表，详见连接日志"
        journal.event(None, notice)
        if quotas:
            traffic.subscriptions(routes.entries, quotas)
            push_traffic()
            # A snapshot refreshes labels. Reloading live system/TUN configs
            # here would also close connections on unrelated applications.
            push_system()
        events.put(("auto_updated", routes.entries, routes.catalog, routes.states(), {}, changed, notice))

    def sync_system():
        try:
            notice = system.refresh()
        except Exception as exc:
            notice = f"无法同步系统代理，请检查 Windows 代理设置。{exc}"
        push_system(notice)

    def notify(client, message, *, warning=False):
        journal.event(client, message, port=routes.ports[client], choice=routes.choice(client))
        events.put(("reconnect_warning" if warning else "reconnect_notice", f"{app_names[client]} · {message}"))

    def network_warning(client, message):
        journal.event(client, message)
        events.put(("shield_warning", f"{app_names[client]} · {message}"))

    gate = RecoveryGate(routes, protection, commands)

    def recovery_failed(client, message):
        try:
            locked = client in protection.locks or protection.options(client)["locked"]
        except (ValueError, OSError):
            locked = True
        if locked:
            reconnect.forget(client)
            protection.isolate(client)
            routes.isolated.add(client)
            try:
                # End existing tunnels too. Leave the saved node and all other
                # applications alone; never substitute system/DIRECT here.
                routes.disable(client)
            except Exception as exc:
                journal.event(client, "停止专用代理失败", detail=type(exc).__name__)
                message += " 请检查专用代理是否已退出。"
            events.put(("state", routes.states(), ""))
            if system.tun or system.core:
                sync_system()
            message = "已停止该应用的临时放行，保留拦截规则。" + message + " 请在「防直连」中重新校验后再开启。"
        notify(client, message, warning=True)

    reconnect = AutoReconnect(log=journal.event, warn=recovery_failed, gate=gate)

    def track_update(client):
        core = routes.cores.get(client)
        if client not in protection.auto or core is None:
            reconnect.forget(client)
        elif core.app and core.app.poll() is None:
            try:
                path = routes.app_path(client)
            except (OSError, ValueError):
                path = None
            if path:
                return reconnect.track(client, core.app, path)
            else:
                reconnect.forget(client)
                recovery_failed(client, "自动接回无法确认安装路径，请检查设置。")
                return False

    def launch(client, *, interactive=False):
        if client in routes.cores and network.ensure(client, interactive=interactive):
            routes.launch(client, protect_network=True)
        else:
            routes.launch(client)
        process = routes.cores[client].app
        watch.track(client, process)
        watch_paths.pop(client, None)
        if track_update(client) is False and client not in routes.cores:
            return False
        return process

    def poll_updates():
        active = {}
        for client in protection.auto.intersection(routes.cores):
            process = routes.cores[client].process
            if not process or process.poll() is not None:
                continue
            try:
                path = routes.app_path(client)
            except (ValueError, OSError):
                path = None  # An installer may be between files.
            active[client] = path, routes.ports[client], process.pid
            if path:
                watch_paths[client] = path
        reconnect.poll(active, gate.prepare, launch, notify)

    def check_outbound():
        nonlocal reported_adapter
        running = bool(routes.cores or system.core or system.tun)
        message, stop = outbound.poll(running)
        if outbound.bound != reported_adapter:
            reported_adapter = outbound.bound
            if reported_adapter:
                journal.event(None, "代理节点已指定物理网卡出口")
            push_options()
        if message:
            journal.event(None, message)
            events.put(("reconnect_notice", message))
        if not stop:
            return
        for client in list(routes.cores):
            reconnect.forget(client)
            try:
                protection.bind(client, None)
            except Exception:
                journal.event(client, "网卡失效，撤销节点临时放行时校验失败")
            try:
                routes.disable(client)
            except Exception:
                journal.event(client, "网卡失效，关闭应用代理失败")
        for name, disable in (("tun", system.disable_tun), ("system", lambda: system.disable(stop_on_error=True))):
            try:
                disable()
            except Exception:
                journal.event(name, "网卡失效，关闭共享代理失败，请检查网络设置")
        events.put(("state", routes.states(), system.error or "物理网卡已失效，请检查网络出口后重新开启。"))
        push_system(system.error)

    try:
        journal.set_app_names(dict(app_names, system="系统代理", tun="TUN 虚拟网卡"))
        try:
            system.recover()
        except Exception as exc:
            system.error = f"上次的系统代理备份恢复失败。{exc}"
        # Optional warm-up overlaps the catalog preview. A read error here is
        # handled by the mandatory guard check when the user enables a client.
        try:
            if any(protection.requested(client) for client in CLIENT_NAMES):
                warm_guard_checks()
        except (OSError, ValueError):
            pass
        try:
            routes.load(legacy=read_choice())
            ready = ("ready", routes.entries, routes.catalog, routes.states(), {}, app_snapshot())
        except Exception as exc:
            ready = ("startup_error", app_snapshot(), routes.states(), str(exc))
        notice = system.error
        if not notice:
            try:
                system.load()
            except Exception as exc:
                notice = f"系统代理未开启。{exc}"
                system.log("启动时未开启系统代理 · " + type(exc).__name__)
        events.put(ready)
        push_options()
        for error in (outbound.error, traffic.quota_error):
            if error:
                journal.event(None, error)
                events.put(("reconnect_notice", error))
        events.put(("domain_enabled", domains.enabled))
        push_system(notice)
        catalog_loaded = ready[0] == "ready"
        if catalog_loaded:
            traffic.subscriptions(routes.entries)
        if schedule.error:
            journal.event(None, schedule.error)
            events.put(("reconnect_notice", schedule.error))
        while True:
            check_outbound()
            try:
                update = system.poll()
                if update:
                    push_system(update)
            except Exception as exc:
                push_system(f"系统代理检查失败。{exc}")
            sampling = dict(routes.cores)
            if system.core:
                sampling["system"] = system.core
            if system.tun:
                sampling["tun"] = system.tun
            if journal.poll(sampling):
                traffic.poll(sampling, routes.choice)
                if traffic.sync_notice:
                    journal.event(None, traffic.sync_notice)
                    events.put(("reconnect_notice", traffic.sync_notice))
                    traffic.sync_notice = ""
                push_traffic()
            for client in watch_paths.keys() - routes.cores.keys():
                del watch_paths[client]
            for client in routes.cores.keys() - watch_paths.keys():
                try:
                    watch_paths[client] = routes.app_path(client)
                except (OSError, ValueError):
                    watch_paths[client] = None
                    journal.event(client, "无法读取客户端路径", detail="请检查设置中的客户端安装路径。")
            core_pids = {client: core.process.pid for client, core in routes.cores.items() if core.process}
            if system.core and system.core.process:
                core_pids["system"] = system.core.process.pid
            domains.tun_active = bool(system.tun)
            watch.poll(journal, routes.ports, active_paths=watch_paths, core_pids=core_pids,
                       choices={c: routes.choice(c) for c in routes.cores},
                       monitor_paths=(monitor_paths | watch_paths) if domains.enabled else None,
                       on_public=domains.public)
            domains.flush(watch.monitor_error)
            protection.poll(routes.cores, notify, refresh=gate.refresh, failed=recovery_failed)
            network.poll(routes.cores, network_warning)
            checks.check_routes(routes)
            if diagnostics_open:
                current = network.states(), routes.states()
                if current != last_network:
                    last_network = current
                    events.put(("network_state", *current))
            if commands.empty():
                poll_updates()
                if job is None and catalog_loaded and schedule.take_due(time()) and routes.entries:
                    work = new_batch()
                    job = ("auto_done", work, downloads.submit(work.automatic))
                    journal.event(None, "开始自动更新订阅")
            observed = watch.snapshot(tun_active=bool(system.tun), recovery=reconnect.progress())
            if observed != reported_routes:
                reported_routes = observed
                events.put(("observed_routes", observed))
            if journal.last_error != reported_log_error:
                reported_log_error = journal.last_error
                events.put(("log_health", reported_log_error))
            completed = None
            try:
                timeout = journal.seconds_to_poll()
                # The controller owns all live routes. Only publish a completed
                # batch here, never prune files underneath an active node test.
                if job and job[2].done() and (probe is None or probe.done()) and commands.empty():
                    command, completed, future = job
                    job, data = None, None
                else:
                    command, data = commands.get(timeout=min(timeout, 0.25) if job else timeout)
            except Empty:
                exited = routes.reap()
                if exited:
                    for client in exited:
                        journal.event(client, "代理进程意外退出", port=routes.ports[client], choice=routes.choice(client))
                    names = "、".join(app_names[c] for c in exited)
                    events.put(("state", routes.states(), f"{names} 的代理已退出，可用开关重新开启。"))
                    sync_system()
                continue
            if command == "close":
                settle(routes.cores, shared=True)
                break
            try:
                if command == "network_view":
                    diagnostics_open, last_network = data, None
                    if not data:
                        for key in CLIENT_NAMES:
                            checks.stop(key)
                elif command == "network_start":
                    checks.start(routes, watch, *data)
                elif command == "network_stop":
                    checks.stop(data)
                elif command == "network_complete":
                    checks.finish(*data)
                elif command == "network_save":
                    client, enabled = data
                    try:
                        network.configure(client, enabled, client in routes.cores)
                    except Exception as exc:
                        journal.event(client, "网络保护设置失败", detail=type(exc).__name__)
                        error = str(exc) if isinstance(exc, (ValueError, RuntimeError)) else "请检查配置目录和授权。"
                    else:
                        error = ""
                    events.put(("network_saved", client, network.states(), error))
                elif command in ("outbound_options", "quota_options"):
                    if command == "outbound_options":
                        running = bool(routes.cores or system.core or system.tun or job
                                       or (probe and not probe.done()) or traffic.using_node())
                        outbound.save(data, running=running)
                        message = "网络出口设置已保存。"
                    else:
                        traffic.configure(data)
                        push_traffic()
                        message = "额度同步设置已保存。"
                    journal.event(None, message)
                    push_options(message)
                elif command == "refresh_traffic":
                    error = traffic.refresh(allow_http=bool(data))
                    if error:
                        journal.event(None, error)
                        events.put(("reconnect_notice", error))
                    push_traffic()
                elif command == "domain_enable":
                    domains.set_enabled(data)
                    events.put(("domain_enabled", domains.enabled))
                    events.put(("domain_done", "已恢复记录。" if data else "已暂停域名记录，普通连接日志仍按原设置运行。"))
                elif command == "domain_clear":
                    domains.clear().add_done_callback(lambda future: events.put((
                        "domain_done", "清空失败，请检查目录权限。" if future.exception() else "已清空域名记录。")))
                elif command == "domain_rule":
                    push_system(system.add_domain_rule(*data), True)
                elif command == "system_enable":
                    choice, takeover = data
                    system.enable(choice=choice, takeover=takeover)
                    push_system("系统代理已开启。", True)
                elif command == "system_disable":
                    settle(shared=True)
                    push_system(system.disable() or "系统代理已关闭。", True)
                elif command == "tun_enable":
                    system.enable_tun(choice=data)
                    push_system("TUN 已开启，应用专用节点优先。", True)
                elif command == "tun_disable":
                    settle(shared=True)
                    push_system(system.disable_tun(), True)
                elif command in ("system_apply", "system_mode", "save_rules", "system_options"):
                    settle(shared=True)
                    push_system(system.update(command, data), True)
                elif command == "manage":
                    events.put(("manager", routes.entries, store.imports(), schedule.settings, store.data_dir))
                elif command == "schedule":
                    schedule.reset(data, time())
                    journal.event(None, "自动更新设置已保存")
                    if job and job[0] == "auto_done" and not data["enabled"]:
                        job[1].cancel.set()
                elif command in ("add_app", "edit_app", "remove_app", "refresh_paths"):
                    selected = None
                    notice = "安装路径已保存，下次启动应用时生效。"
                    if command == "add_app":
                        selected = routes.add_app(*data)
                        notice = "应用已添加。请先应用节点，再开启代理。"
                    elif command == "edit_app":
                        selected = data[0]
                        routes.edit_app(*data)
                        notice = "应用设置已保存。"
                    elif command == "remove_app":
                        if any(rule["target"] == data for rule in system.rules):
                            raise ValueError("请先在规则管理中删除或改绑该应用的域名规则。")
                        routes.remove_app(data)
                        notice = "已从列表移除应用。"
                    watch_paths.clear()
                    if command == "refresh_paths":
                        network.poll(routes.cores, network_warning, recheck_paths=True)
                    apps = app_snapshot()
                    events.put(("apps_changed", apps, routes.states(), selected, notice))
                    if system.tun or system.core:
                        sync_system()
                elif command in ("protection", "protection_set", "guard_on", "guard_off"):
                    if command == "guard_on":
                        protection.enable(data)
                    elif command == "guard_off":
                        protection.disable(data)
                        reconnect.forget(data)
                    elif command == "protection_set":
                        client, guard, locked, auto = data
                        if client in gate.pins:
                            raise ValueError("正在保护原节点，修改防直连前请先关闭该应用的代理开关。")
                        core = routes.cores.get(client)
                        protection.configure(client, guard, locked, auto, core.process if core else None)
                        if client in routes.isolated and not locked:
                            routes.isolated.discard(client)
                            events.put(("state", routes.states(), ""))
                        track_update(client)
                    events.put(("protection", protection.states(), "", command))
                elif command == "save":
                    # User edits take precedence over an unfinished automatic batch.
                    if job:
                        job[1].cancel.set()
                    work = new_batch()
                    job = ("save_done", work, downloads.submit(work.prepare, *data))
                elif command == "auto_done":
                    if not completed.cancel.is_set():
                        try:
                            publish_updates(completed, future.result())
                        except Exception as exc:
                            journal.event(None, "自动更新未完成", detail=type(exc).__name__)
                            events.put(("reconnect_notice", "订阅自动更新未完成，请查看连接日志。"))
                elif command == "save_done":
                    command = "save"
                    prepared = future.result()
                    previous = routes.states()
                    if gate.pins:
                        raise ValueError("正在等待原节点接回，暂不重载订阅。请在接回后再保存。")
                    settle(routes.cores, shared=True)
                    renames = routes.apply_subscriptions(prepared)
                    catalog_loaded = True
                    for client, state in routes.states().items():
                        if previous[client]["enabled"]:
                            action = "订阅更新后路由生效" if state["enabled"] else "节点已移除，代理关闭"
                            journal.event(client, action, port=state["port"], choice=state["choice"] or previous[client]["choice"])
                    events.put(("saved", routes.entries, routes.catalog, routes.states(), renames))
                    traffic.subscriptions(routes.entries, prepared.quotas)
                    push_traffic()
                    sync_system()
                elif command == "probe":
                    probe = batch.submit(probe_batch, dict(routes.profiles), events, tuple(data), stopping, outbound)
                else:
                    detail = None
                    if command in ("apply", "enable"):
                        client, choice = data
                        if client in gate.pins:
                            raise ValueError("正在等待原节点接回。若要更换节点，请先关闭该应用的代理开关。")
                        if command == "enable":
                            started = perf_counter()
                            if client in CLIENT_NAMES:
                                core = routes.cores.get(client)
                                protection.ensure(client, core.process if core else None)
                                network.ensure(client, interactive=True)
                            guard_done = perf_counter()
                        previous_core = routes.cores.get(client)
                        if previous_core:
                            settle((client,), shared=True)
                        routes.select(client, choice, enable=command == "enable")
                        if previous_core:
                            traffic.switched(client, previous_core, routes.choice(client))
                        if command == "enable":
                            if client in protection.locks:
                                try:
                                    protection.bind(client, routes.cores[client].process)
                                except Exception:
                                    routes.disable(client)
                                    raise
                            ready = perf_counter()
                            detail = (f"开启耗时={(ready-started)*1000:.0f} ms，"
                                      f"防直连检查={(guard_done-started)*1000:.0f} ms，"
                                      f"内核及节点={(ready-guard_done)*1000:.0f} ms")
                        notice = "节点已保存。"
                        if client in routes.cores:
                            notice = "代理已开启。" if command == "enable" else "节点已应用，新连接生效。"
                        action = "代理开启" if command == "enable" else "应用节点"
                    elif command == "disable":
                        client = data
                        settle((client,), shared=True)
                        reconnect.forget(client)
                        if client in protection.auto:
                            detail = "已取消本次自动接回跟踪。下次请通过「启动」重新建立跟踪。"
                        try:
                            protection.bind(client, None)
                        finally:
                            routes.disable(client)
                        action = "代理关闭"
                        notice = "专用端口已关闭。"
                    elif command == "launch":
                        client = data
                        if client in gate.pins:
                            reconnect.manual_launch(client, routes.app_path(client))
                        if client in CLIENT_NAMES:
                            core = routes.cores.get(client)
                            protection.ensure(client, core.process if core else None)
                        process = launch(client, interactive=True)
                        if process is False:
                            raise RuntimeError("自动接回跟踪失败，已停止该应用的代理。")
                        action = f"启动客户端 PID={process.pid}"
                        if client in CLIENT_NAMES and client not in protection.auto:
                            detail = "自动接回未开启"
                        notice = "已请求通过专用代理启动。"
                    else:
                        raise ValueError(f"未知操作 {command}")
                    journal.event(client, action, port=routes.ports[client], choice=routes.choice(client), detail=detail)
                    name = app_names[client]
                    events.put(("state", routes.states(), f"{name} · {notice}"))
                    if command != "launch" and (system.tun or system.core):
                        sync_system()
            except ProxyConflict as exc:
                if command == "system_enable" and not data[1]:
                    events.put(("proxy_conflict", data[0], str(exc)))
                else:
                    events.put(("failed", command, str(exc)))
            except Exception as exc:
                # Exception text can include subscription URLs or credentials.
                target = data[0] if command in ("apply", "enable", "protection_set") else data
                target = target if isinstance(target, str) and target in routes.ports else None
                if command in ("tun_enable", "tun_disable"):
                    target = "tun"
                detail = str(exc) if isinstance(exc, (TunHandshakeError, NodeSwitchError)) else type(exc).__name__
                journal.event(target, "操作失败", port=routes.ports.get(target),
                              detail=f"{command} ({detail})")
                if command in ("guard_on", "guard_off", "protection_set"):
                    events.put(("protection", protection.states(), str(exc), command))
                    continue
                events.put(("state", routes.states(), ""))
                events.put(("failed", command, str(exc)))
                if command in ("tun_enable", "tun_disable"):
                    push_system()
                if command in ("enable", "disable", "apply", "save") and (system.core or system.tun):
                    sync_system()
            finally:
                if completed:
                    for action, via in completed.messages:
                        journal.event(None, action, choice=via)
                    try:
                        store.prune(routes.entries)
                    except OSError:
                        pass
    except Exception as exc:
        events.put(("fatal", str(exc)))
    finally:
        stopping.set()
        if job:
            job[1].cancel.set()
        try:
            try:
                system.disable_tun()
            except Exception as exc:
                journal.event("tun", "释放 TUN 路由异常", detail=type(exc).__name__)
                events.put(("tun_stop_failed", str(exc)))
            try:
                system.disable()
            except Exception as exc:
                system.log("恢复 Windows 代理失败 · " + type(exc).__name__)
                events.put(("restore_failed", str(exc)))
            for client in CLIENT_NAMES:
                reconnect.forget(client)
            protection.close()
            network.close()
            for client in routes.cores:
                journal.event(client, "工具退出，关闭代理", port=routes.ports[client], choice=routes.choice(client))
            routes.close()
        finally:
            journal.flush()
            try:
                domains.close()
                checks.close()
                downloads.shutdown(wait=True, cancel_futures=True)
                batch.shutdown(wait=True, cancel_futures=True)
                traffic.close()
            finally:
                close_guard_checks()
                events.put(("stopped",))


def _check_indicator(root, style):
    # The clam theme draws a cross. Use a check mark that is independent of
    # installed symbol fonts, keeping ttk's keyboard and variable bindings.
    if "AntiWall.indicator" not in style.element_names():
        size = max(15, round(root.winfo_fpixels("11p")))

        def image(color, checked):
            box = tk.PhotoImage(master=root, width=size + 5, height=size)
            box.put(color, to=(0, 0, size, size))
            if not checked:
                box.put("#ffffff", to=(1, 1, size - 1, size - 1))
                return box
            for x in range(round(size * .19), round(size * .82)):
                y = round(size * .68 - abs(x - size * .40))
                box.put("#ffffff", to=(x, y - 1, x + 1, y + max(2, size // 8)))
            return box

        off, on = image("#82add4", False), image("#1765c1", True)
        inactive, inactive_on = image("#c7d6e5", False), image("#89a8c5", True)
        root.check_images = (off, on, inactive, inactive_on)
        style.element_create("AntiWall.indicator", "image", off, ("disabled", "selected", inactive_on),
                             ("disabled", inactive), ("selected", on))
    style.layout("TCheckbutton", [("Checkbutton.padding", {"sticky": "nswe", "children": [
        ("AntiWall.indicator", {"side": "left", "sticky": ""}),
        ("Checkbutton.focus", {"side": "left", "sticky": "w", "children": [
            ("Checkbutton.label", {"sticky": "nswe"})]})]})])


def configure_theme(root):
    style = ttk.Style(root)
    style.theme_use("clam")
    _check_indicator(root, style)
    font = ("Microsoft YaHei UI", 10)
    root.option_add("*TCombobox*Listbox.font", font)
    root.option_add("*TCombobox*Listbox.background", "#ffffff")
    root.option_add("*TCombobox*Listbox.foreground", "#12345a")
    root.option_add("*TCombobox*Listbox.selectBackground", "#ddeeff")
    root.option_add("*TCombobox*Listbox.selectForeground", "#12345a")
    root.configure(background="#eff7ff")
    blue, ink, white, muted = "#1765c1", "#12345a", "#ffffff", "#346391"
    pale, edge, selected = "#eff7ff", "#bad7f5", "#ddeeff"
    style.configure(".", background=white, foreground=ink, font=font, bordercolor=edge,
                    troughcolor=pale, lightcolor=white, darkcolor=edge, focuscolor=blue)
    style.configure("TFrame", background=white)
    style.configure("TLabel", background=white, foreground=ink)
    style.configure("Heading.TLabel", font=("Microsoft YaHei UI", 16, "bold"))
    style.configure("Section.TLabel", font=("Microsoft YaHei UI", 12, "bold"))
    style.configure("Muted.TLabel", foreground=muted)
    style.configure("Active.TLabel", background="#e8f4ff", foreground="#13558e",
                    font=("Microsoft YaHei UI", 10, "bold"), padding=(12, 7))
    style.configure("TButton", background=white, foreground="#1b5388", bordercolor="#bad7f5",
                    lightcolor=white, darkcolor=white, padding=(10, 6), focuscolor=blue, borderwidth=1)
    style.map("TButton", background=[("pressed", selected), ("active", pale)],
              foreground=[("disabled", "#6994ba")], bordercolor=[("focus", blue)],
              lightcolor=[("pressed", selected)], darkcolor=[("pressed", edge)])
    style.configure("TMenubutton", background=white, foreground=ink, arrowcolor=blue, bordercolor=edge,
                    lightcolor=white, darkcolor=white, padding=(10, 6), borderwidth=1)
    style.map("TMenubutton", background=[("pressed", selected), ("active", pale)],
              foreground=[("disabled", "#6994ba")], bordercolor=[("focus", blue)])
    style.configure("Primary.TButton", background=blue, foreground=white, bordercolor=blue,
                    lightcolor=blue, darkcolor=blue, focuscolor=white)
    style.map("Primary.TButton", background=[("disabled", "#e5f1fc"), ("active", "#174c9f")],
              foreground=[("disabled", "#6388ac"), ("!disabled", white)])
    style.configure("TCombobox", padding=(5, 4), fieldbackground=white, background=pale,
                    bordercolor=edge, lightcolor=white, darkcolor=edge, arrowcolor=muted)
    style.map("TCombobox", fieldbackground=[("readonly", white)], background=[("active", selected), ("pressed", selected)],
              arrowcolor=[("disabled", "#84a4c3")], bordercolor=[("focus", blue)],
              foreground=[("readonly", ink)], selectbackground=[("readonly", white)], selectforeground=[("readonly", ink)])
    style.configure("NodeSearch.TEntry", padding=(5, 4))
    style.configure("TEntry", padding=5, fieldbackground=white, background=white,
                    bordercolor=edge, lightcolor=white, darkcolor=white, insertcolor=ink)
    style.map("TEntry", bordercolor=[("focus", blue)], lightcolor=[("focus", white)],
              darkcolor=[("focus", white)], background=[("readonly", pale)])
    style.configure("TScrollbar", troughcolor=pale, background="#d6e9fc", bordercolor=edge,
                    lightcolor="#d6e9fc", darkcolor=edge, arrowcolor=muted, gripcount=0)
    style.map("TScrollbar", background=[("pressed", "#96c4ee"), ("active", "#bfdcf7")])
    for control in ("TRadiobutton", "TCheckbutton"):
        style.configure(control, background=white, foreground=ink, indicatorbackground=white,
                        indicatorforeground=blue, upperbordercolor="#82add4", lowerbordercolor="#82add4")
        style.map(control, background=[("active", white)], indicatorbackground=[
            ("disabled", pale), ("pressed", selected), ("selected", selected), ("active", pale)])
    style.configure("Treeview", rowheight=30, background=white, fieldbackground=white, bordercolor="#bad7f5")
    style.map("Treeview", background=[("selected", "#ddeeff")], foreground=[("selected", "#174c8c")])
    style.map("Nodes.Treeview", background=[("selected", blue)], foreground=[("selected", white)])
    style.configure("Treeview.Heading", background=pale, foreground=muted, bordercolor=edge, lightcolor=pale,
                    darkcolor=edge, relief="flat", font=("Microsoft YaHei UI", 10, "bold"), padding=(5, 4))
    style.map("Treeview.Heading", background=[("active", selected)])
    style.configure("TSeparator", background=edge)
    style.configure("Panel.TFrame", bordercolor=edge, borderwidth=1, relief="solid")
    style.configure("Settings.TNotebook.Tab", padding=(14, 6))
    style.map("Settings.TNotebook.Tab", background=[("selected", blue), ("active", selected)],
              foreground=[("disabled", muted), ("selected", white)])


class SettingsDialog(tk.Toplevel):
    def __init__(self, owner, submit, state, focus_client=None, *, on_change, options=None,
                 subscriptions=(), catalog=None):
        super().__init__(owner)
        self.iconbitmap(str(ICON_PATH))
        self.title("设置")
        self.transient(owner)
        self.tabs = ttk.Notebook(self, style="Settings.TNotebook")
        self.tabs.pack(fill="both", expand=True, padx=14, pady=(12, 0))
        form = ttk.Frame(self.tabs, padding=(14, 10))
        self.tabs.add(form, text="应用路径与 TUN 服务")
        form.columnconfigure(1, weight=1)
        self.submit = submit
        self.pending = None
        self.notice = tk.StringVar(self)
        ttk.Label(form, text="预设应用安装路径", style="Section.TLabel").grid(
            row=0, column=0, columnspan=3, sticky="w", pady=(0, 8))
        try:
            configured = stored_app_paths()
        except (OSError, ValueError) as exc:
            configured = {}
            self.notice.set(str(exc))
        self.paths = {}
        self.automatic = {}
        for index, client in enumerate(CLIENT_PORTS, start=1):
            ttk.Label(form, text=CLIENT_NAMES[client]).grid(row=index, column=0, sticky="w", padx=(0, 8))
            detected = None
            if not configured.get(client):
                try:
                    detected = default_app_path(client)
                except OSError:
                    pass
            self.automatic[client] = str(detected) if detected else ""
            value = tk.StringVar(self, value=configured.get(client) or self.automatic[client])
            self.paths[client] = value
            field = ttk.Entry(form, textvariable=value, width=46)
            field.grid(row=index, column=1, sticky="ew", pady=4)
            field.after_idle(field.xview_moveto, 1.0)
            field.bind("<Return>", lambda event: self.save())
            if client == focus_client:
                self.after_idle(field.focus_set)
            ttk.Button(form, text="浏览…", width=5, command=lambda c=client: self.browse(c)).grid(
                row=index, column=2, padx=(5, 0))
        ttk.Label(form, text="留空时自动查找已安装的客户端。", style="Muted.TLabel").grid(
            row=4, column=0, columnspan=3, sticky="w", pady=(6, 2))
        self.saved_paths = self.path_values()
        self.service_panel = ServicePanel(form, tun_active=bool(state.get("tun_enabled")), on_change=on_change)
        self.service_panel.grid(row=5, column=0, columnspan=3, sticky="ew", pady=(10, 0))
        self.options = SystemOptions(self.tabs, state)
        self.saved_options = self.options.values()
        self.tabs.add(self.options, text="系统代理与内网", state="disabled" if state.get("error") else "normal")
        interface, quota, current = options or (None, None, "")
        self.outbound = OutboundPanel(self.tabs, interface, current)
        self.quota = QuotaPanel(self.tabs, quota, subscriptions, catalog or {})
        self.tabs.add(self.outbound, text="网络出口")
        self.tabs.add(self.quota, text="额度同步")
        self.pages = {"outbound_options": self.outbound, "quota_options": self.quota}
        self.saved_pages = {k: page.values() for k, page in self.pages.items()}
        ttk.Label(self, textvariable=self.notice, style="Muted.TLabel", wraplength=560).pack(
            fill="x", padx=16, pady=(5, 0))
        actions = ttk.Frame(self)
        actions.pack(fill="x", padx=14, pady=(4, 12))
        ttk.Button(actions, text="配置文件夹", command=self.open_folder).pack(side="left")
        self.save_button = ttk.Button(actions, text="保存路径", style="Primary.TButton", command=self.save)
        self.save_button.pack(side="right")
        self.tabs.bind("<<NotebookTabChanged>>", self.update_save_button)
        ttk.Button(actions, text="关闭", command=self.dismiss).pack(side="right", padx=6)
        self.protocol("WM_DELETE_WINDOW", self.dismiss)
        self.bind("<Escape>", lambda event: self.dismiss())
        self.resizable(True, False)
        self.update_idletasks()
        self.minsize(max(600, self.winfo_reqwidth()), self.winfo_reqheight())
        self.tk.call("tk::PlaceWindow", self._w, "widget", owner._w)
        self.grab_set()

    def dismiss(self):
        if self.service_panel.busy or self.pending:
            return False
        if (self.path_values() != self.saved_paths or self.options.values() != self.saved_options
                or any(page.values() != self.saved_pages[k] for k, page in self.pages.items())):
            if not messagebox.askyesno("关闭设置", "仍有未保存的更改，确定放弃并关闭吗？",
                                       parent=self, default=messagebox.NO):
                return False
        self.destroy()
        return True

    def browse(self, client):
        current = self.paths[client].get().strip()
        options = {"initialdir": str(Path(current).parent)} if current else {}
        chosen = filedialog.askopenfilename(parent=self.winfo_toplevel(),
                                            title=f"选择 {CLIENT_NAMES[client]} 程序",
                                            filetypes=[("Windows 程序", "*.exe")], **options)
        if chosen:
            self.paths[client].set(chosen)

    def open_folder(self):
        try:
            os.startfile(str(config_dir()))
        except OSError as exc:
            self.notice.set(str(exc))

    def path_values(self):
        return {client: field.get().strip() for client, field in self.paths.items()}

    def update_save_button(self, event=None):
        options = self.tabs.index("current") != 0
        self.save_button.configure(text="保存选项" if options else "保存路径",
                                   state="disabled" if self.pending else "normal")

    def save(self):
        if self.pending:
            return
        for command, page in self.pages.items():
            if self.tabs.select() == str(page):
                try:
                    values = page.validated() if page is self.quota else page.values()
                except ValueError as exc:
                    self.notice.set(str(exc))
                    return
                self.pending = command
                self.submitted_page = page.values()
                self.notice.set("正在保存选项…")
                self.update_save_button()
                self.submit(self.pending, values, self.notice.get())
                return
        if self.tabs.select() == str(self.options):
            self.pending = "system_options"
            self.submitted_options = self.options.values()
            self.notice.set("正在保存系统选项…")
            self.update_save_button()
            self.submit(self.pending, self.submitted_options, self.notice.get())
            return
        values = self.path_values()
        try:
            save_app_paths({client: "" if path == self.automatic[client] else path
                            for client, path in values.items()})
        except (OSError, ValueError) as exc:
            self.notice.set(str(exc))
            return
        self.saved_paths = values
        self.pending = "refresh_paths"
        self.notice.set("正在更新应用路径…")
        self.update_save_button()
        self.submit(self.pending, None, self.notice.get())

    def finish_save(self, error=""):
        if not self.pending:
            return
        if self.pending in self.pages:
            if not error:
                self.saved_pages[self.pending] = self.submitted_page
            self.notice.set(error or "选项已保存。")
        elif self.pending == "refresh_paths":
            self.notice.set(f"路径已保存，更新失败。{error}" if error else "应用路径已保存。")
        else:
            if not error:
                self.saved_options = self.submitted_options
            self.notice.set(error or "系统代理选项已保存。")
        self.pending = None
        self.update_save_button()


class ProtectionDialog(tk.Toplevel):
    options = ("guard", "locked", "reconnect")

    def __init__(self, owner, submit):
        super().__init__(owner)
        self.title("客户端防直连")
        self.iconbitmap(str(ICON_PATH))
        self.transient(owner)
        self.submit = submit
        self.pending = None
        self.saved = {}
        self.values = {}
        self.controls = []
        self.labels = {}
        frame = ttk.Frame(self, padding=(18, 14))
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="客户端防直连", style="Section.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(frame, text="逐行保存。取消勾选后再应用，即可解除对应设置。", style="Muted.TLabel").grid(
            row=0, column=1, sticky="e")
        table = ttk.Frame(frame, style="Panel.TFrame")
        table.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(12, 14))
        for col, title in enumerate(("应用", "防直连", "锁定节点", "自动接回", "状态", "操作")):
            ttk.Label(table, text=title, anchor="w" if col in (0, 4) else "center",
                      background="#eff7ff", foreground="#346391", padding=(10, 6)).grid(
                row=0, column=col, sticky="ew")
        for row, client in enumerate(CLIENT_PORTS, 1):
            ttk.Label(table, text=CLIENT_NAMES[client]).grid(row=row, column=0, sticky="w", padx=10)
            self.values[client] = {}
            for col, key in enumerate(self.options, 1):
                self.values[client][key] = tk.BooleanVar(self)
                check = ttk.Checkbutton(table, variable=self.values[client][key], padding=(12, 7),
                                        command=lambda c=client, k=key: self.changed(c, k))
                check.grid(row=row, column=col)
                self.controls.append(check)
            self.labels[client] = ttk.Label(table, width=20, wraplength=160, style="Muted.TLabel")
            self.labels[client].grid(row=row, column=4, sticky="w", padx=10)
            apply = ttk.Button(table, text="应用 / 校验", style="Primary.TButton",
                               command=lambda c=client: self.request(c))
            apply.grid(row=row, column=5, padx=8, pady=5)
            self.controls.append(apply)
        table.update_idletasks()
        hints = ttk.Frame(frame)
        hints.grid(row=2, column=0, columnspan=2, sticky="ew")
        for row, (name, help_text) in enumerate((
            ("防直连", "阻止受保护程序直连外网。退出 Anti.Wall 后，Windows 规则仍然生效。"),
            ("锁定节点", "需管理员授权。仅放行专用代理和已识别的本机通信。退出工具后仍拦截，需取消勾选并应用才能解除。"),
            ("共用组件", "仅保护已识别的程序。其他工具调用同一份辅助程序也会受影响。锁定时会自动校验更新后的路径。"),
            ("自动接回", "从本工具启动后，退出起 120 秒内观察重启。配合防直连和锁定节点，接回前核对原节点，失败则停止放行。"
                         "仅勾选自动接回无法拦截直连。请按提示保存工作。"),
        )):
            ttk.Label(hints, text=name).grid(row=row, column=0, sticky="nw", padx=(0, 14), pady=3)
            ttk.Label(hints, text=help_text, wraplength=table.winfo_reqwidth() - 105,
                      justify="left", style="Muted.TLabel").grid(row=row, column=1, sticky="w", pady=3)
        footer = ttk.Frame(frame)
        footer.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(10, 0))
        self.notice = ttk.Label(footer, wraplength=table.winfo_reqwidth() - 145, justify="left")
        self.notice.pack(side="left")
        ttk.Button(footer, text="关闭", command=self.destroy).pack(side="right")
        self.resizable(False, False)
        self.bind("<Escape>", lambda event: self.destroy())
        self.tk.call("tk::PlaceWindow", self._w, "widget", owner._w)
        self.grab_set()

    def dirty(self, client):
        return client in self.saved and any(
            self.values[client][key].get() != self.saved[client][key] for key in self.options)

    def show_status(self, client):
        self.labels[client].configure(text="待应用" if self.dirty(client) else self.saved[client]["status"])

    def changed(self, client, key):
        values = self.values[client]
        if key == "locked" and values["locked"].get():
            values["guard"].set(True)
        elif key == "guard" and not values["guard"].get():
            values["locked"].set(False)
        self.show_status(client)

    def render(self, states, error=""):
        for client, state in states.items():
            # A per-row save also returns the other clients' persisted settings.
            if client == self.pending or not self.dirty(client):
                for key in self.options:
                    self.values[client][key].set(state[key])
            self.saved[client] = state.copy()
            self.show_status(client)
        self.pending = None
        self.notice.configure(text=error, foreground="#b63227")
        for control in self.controls:
            control.state(["!disabled"])

    def request(self, client):
        self.pending = client
        for control in self.controls:
            control.state(["disabled"])
        self.notice.configure(text=f"正在应用 {CLIENT_NAMES[client]} 的设置…", foreground="#346391")
        choices = tuple(self.values[client][key].get() for key in self.options)
        self.submit("protection_set", (client, *choices), "正在处理防直连设置…")


class Picker:
    def __init__(self, root, initial):
        self.root = root
        self.initial = initial
        self.client = "antigravity"
        self.system = dict(DEFAULT_SETTINGS, enabled=False, port=SYSTEM_PORT, autostart=False, rules=[], error="")
        self.apps = {c: {"name": CLIENT_NAMES[c], "port": port, "path": "", "kind": "preset"}
                     for c, port in CLIENT_PORTS.items()}
        self.states = {c: {"enabled": False, "choice": None, "port": port} for c, port in CLIENT_PORTS.items()}
        self.candidates = {}
        self.catalog = {}
        self.subscription_labels = []
        self.extra_options = None
        self.results = {}
        self.rows = {}
        self.waiting = set()
        self.test_total = 0
        self.dialog = None
        self.tray = None
        self.hidden_to_tray = False
        self.commands = Queue()
        self.events = Queue()
        self.busy = True
        self.pending_enable = None
        self.observed_routes = {}
        self.diagnostic_ips = {}
        self.route_notice = ""
        self.log_view = None
        self.domain_error = ""
        self.domain_enabled = True
        self.stopped = False
        self.closing = False
        root.title(APP_TITLE)
        root.iconbitmap(str(ICON_PATH))
        root.protocol("WM_DELETE_WINDOW", self.hide_to_tray)
        root.bind("<Unmap>", self._on_unmap, add="+")
        root.bind("<Destroy>", self._on_destroy, add="+")
        configure_theme(root)
        root.rowconfigure(0, weight=1)
        root.columnconfigure(0, weight=1)
        frame = ttk.Frame(root, padding=(14, 11))
        frame.grid(sticky="nsew", padx=6, pady=6)
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(3, weight=1)
        header = ttk.Frame(frame)
        header.grid(row=0, column=0, sticky="ew")
        ttk.Label(header, text="代理管理", style="Heading.TLabel").pack(side="left")
        self.settings_button = ttk.Button(header, text="设置", command=self.settings)
        self.settings_button.pack(side="right")
        self.manage_button = ttk.Button(header, text="订阅管理", command=self.manage)
        self.manage_button.pack(side="right", padx=(0, 7))
        self.log_error = ""
        self.log_button = ttk.Button(header, text="连接日志", command=self.open_log)
        self.log_button.pack(side="right", padx=(0, 7))
        self.domain_button = ttk.Button(header, text="域名监控", command=self.open_domains)
        self.domain_button.pack(side="right", padx=(0, 7))
        self.guard_button = ttk.Button(header, text="防直连", command=self.show_protection)
        self.guard_button.pack(side="right", padx=(0, 7))
        self.rules_button = ttk.Button(header, text="规则管理", command=self.show_rules)
        self.rules_button.pack(side="right", padx=(0, 7))

        self.system_panel = SystemPanel(frame, lambda: self.select_client("system"), self.toggle_system,
                                        self.change_mode, toggle_tun=self.toggle_tun)
        self.system_panel.grid(row=1, column=0, sticky="ew", pady=(8, 0))

        apps_panel = ttk.Frame(frame, padding=(12, 9), style="Panel.TFrame")
        apps_panel.grid(row=2, column=0, sticky="ew", pady=(8, 8))
        apps_header = ttk.Frame(apps_panel)
        apps_header.pack(fill="x", pady=(0, 7))
        ttk.Label(apps_header, text="应用列表", style="Section.TLabel").pack(side="left")
        self.add_button = ttk.Button(apps_header, text="＋ 添加应用", style="Primary.TButton",
                                     command=self.edit_application)
        self.add_button.pack(side="right")
        self.diagnostic_button = ttk.Button(apps_header, text="网络诊断", command=self.open_diagnostics)
        self.diagnostic_button.pack(side="right", padx=(0, 7))
        self.app_list = AppList(apps_panel, self.select_client, self.toggle_client, self.launch_client,
                                self.edit_application, self.remove_application, self.show_rules)
        self.app_list.pack(fill="x")

        panel = ttk.Frame(frame, padding=(12, 11), style="Panel.TFrame")
        panel.grid(row=3, column=0, sticky="nsew")
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(1, weight=1)
        toolbar = ttk.Frame(panel)
        toolbar.grid(row=0, column=0, sticky="ew", pady=(0, 9))
        self._build_node_filters(toolbar)

        table = ttk.Frame(panel)
        table.grid(row=1, column=0, sticky="nsew")
        table.columnconfigure(0, weight=1)
        table.rowconfigure(0, weight=1)
        self.tree = ttk.Treeview(table, columns=("node", "state", "group", "delay"), show="headings",
                                 style="Nodes.Treeview", selectmode="browse", height=4)
        for field, label, width, anchor in (("node", "节点", 158, "w"), ("state", "状态", 92, "center"),
                                            ("group", "订阅", 125, "w"),
                                            ("delay", "延迟", 100, "e")):
            self.tree.heading(field, text=label, anchor=anchor)
            self.tree.column(field, width=width, minwidth=48, anchor=anchor, stretch=(field == "node"))
        self.tree.tag_configure("unreachable", foreground="#935625")
        self.tree.grid(row=0, column=0, sticky="nsew")
        bar = ttk.Scrollbar(table, orient="vertical", command=self.tree.yview)
        bar.grid(row=0, column=1, sticky="ns")
        self.tree.configure(yscrollcommand=bar.set)
        self.tree.bind("<<TreeviewSelect>>", self.pick_result)
        self.tree.bind("<Return>", lambda event: self.apply_node())
        buttons = ttk.Frame(panel)
        buttons.grid(row=2, column=0, sticky="ew", pady=(9, 0))
        self._build_test_buttons(buttons)
        self.apply = ttk.Button(buttons, text="应用节点", style="Primary.TButton", command=self.apply_node)
        self.apply.pack(side="right")
        ttk.Label(buttons, textvariable=self.node_matches, style="Muted.TLabel").pack(side="left", padx=6)

        self.progress = tk.StringVar(root)
        self.status = tk.StringVar(root, value="正在读取节点…")
        footer = ttk.Frame(frame)
        footer.grid(row=5, column=0, sticky="ew", pady=(6, 0))
        footer.columnconfigure(0, weight=1)
        # Let the window size the message column. A label sized to its text
        # otherwise resizes the entire window on every proxy state change.
        status_label = ttk.Label(footer, textvariable=self.status, style="Muted.TLabel",
                                 width=1, anchor="w", justify="left")
        status_label.grid(row=0, column=0, sticky="nsew")
        footer.configure(height=2 * status_label.winfo_reqheight())
        footer.grid_propagate(False)
        footer.rowconfigure(0, weight=1)
        status_label.bind("<Configure>", lambda event: status_label.configure(wraplength=max(1, event.width - 4)))
        ttk.Label(footer, textvariable=self.progress, style="Muted.TLabel").grid(row=0, column=1, sticky="e", padx=(7, 0))
        self.controls()
        # Measure once with the current Windows fonts and scaling. Node names
        # and status updates must not resize the window or hide the controls.
        root.update_idletasks()
        width = min(1000, max(1, root.winfo_screenwidth() - 32))
        height_limit = min(root.maxsize()[1], root.winfo_screenheight() - 85)
        overflow = root.winfo_reqheight() - height_limit
        if overflow > 45:
            lines = 2 if overflow > 90 else 3
            self.app_list.canvas.configure(height=lines * self.app_list.row_height)
            root.update_idletasks()
        height = min(root.winfo_reqheight(), height_limit)
        # Freeze the previous window footprint. The node table is the only
        # elastic row, so collapsing traffic gives the space back to it.
        frame.configure(padding=(14, 6))
        self.system_panel.grid_configure(pady=(5, 0))
        apps_panel.configure(padding=(12, 6))
        apps_panel.grid_configure(pady=5)
        apps_header.pack_configure(pady=(0, 4))
        self.app_list.canvas.configure(height=min(3 * self.app_list.row_height,
                                                  self.app_list.canvas.winfo_reqheight()))
        panel.configure(padding=(12, 5))
        toolbar.grid_configure(pady=(0, 4))
        buttons.grid_configure(pady=(4, 0))
        footer.grid_configure(pady=(4, 0))
        self.traffic = TrafficPanel(frame, self.refresh_quotas)
        self.traffic.grid(row=4, column=0, sticky="ew", pady=(5, 0))
        root.update_idletasks()
        # Leave room for the table header and at least two selectable nodes.
        excess = root.winfo_reqheight() - height - 60
        if excess > 0:
            self.traffic.set_max_rows(3 - (excess + self.traffic.row_height - 1) // self.traffic.row_height)
        root.geometry(f"{width}x{height}")
        root.minsize(width, height)
        root.maxsize(width, height)
        root.resizable(False, False)
        self._ensure_tray()
        self.worker = Thread(target=serve, args=(self.commands, self.events), name="node-picker")
        self.worker.start()
        root.after(80, self.poll)

    def _build_node_filters(self, toolbar):
        toolbar.columnconfigure(0, weight=1)
        self.node_heading = tk.StringVar(toolbar)
        ttk.Label(toolbar, textvariable=self.node_heading, style="Section.TLabel", width=1,
                  anchor="w").grid(row=0, column=0, sticky="ew")
        self.available_only = tk.BooleanVar(toolbar, value=False)
        self.available_check = ttk.Checkbutton(toolbar, text="仅展示可用节点", variable=self.available_only,
                                               command=lambda: self.refresh_nodes(reveal=True))
        self.available_check.grid(row=0, column=1, padx=(6, 12))
        ttk.Label(toolbar, text="筛选节点", style="Muted.TLabel").grid(row=0, column=2, padx=7)
        self.node_query = tk.StringVar(toolbar)
        self.node_matches = tk.StringVar(toolbar)
        search_width = 18 if toolbar.winfo_fpixels("1i") > 110 else 24
        self.search_entry = ttk.Entry(toolbar, textvariable=self.node_query, width=search_width, style="NodeSearch.TEntry")
        self.search_entry.grid(row=0, column=3, sticky="ew")
        self.clear_search = ttk.Button(toolbar, text="清空", width=5, padding=(5, 2),
                                       command=self._clear_node_search, state="disabled")
        self.clear_search.grid(row=0, column=4, sticky="ns", padx=6)
        self.group_combo = ttk.Combobox(toolbar, state="readonly", width=10, values=("全部订阅",))
        self.group_combo.grid(row=0, column=5)
        self.group_combo.current(0)
        self.group_combo.bind("<<ComboboxSelected>>", lambda event: self.refresh_nodes(reveal=True))
        self.node_query.trace_add("write", lambda *_: self.refresh_nodes(reveal=True))
        self.search_entry.bind("<Escape>", self._clear_node_search)
        self.root.bind("<Control-f>", self._focus_node_search)
        self.node_marks = {}
        self.batch_nodes = []

    def _build_test_buttons(self, parent):
        self.single_button = ttk.Button(parent, text="测速", command=self.request_test)
        self.all_button = ttk.Button(parent, text="全部测速", command=lambda: self.request_test(True))
        self.single_button.pack(side="left")
        self.all_button.pack(side="left", padx=6)

    def _focus_node_search(self, event=None):
        self.search_entry.focus_set()
        self.search_entry.selection_range(0, "end")
        return "break"

    def _clear_node_search(self, event=None):
        self.node_query.set("")
        self.search_entry.focus_set()
        return "break"

    def controls(self):
        available = not (self.busy or self.closing or self.stopped)
        selected = self.selected_row() is not None
        self.settings_button.configure(state="normal" if not (self.closing or self.busy) else "disabled")
        self.manage_button.configure(state="normal" if available and not self.waiting else "disabled")
        self.guard_button.configure(state="normal" if available else "disabled")
        self.domain_button.configure(state="normal" if available else "disabled")
        self.add_button.configure(state="normal" if available else "disabled")
        self.diagnostic_button.configure(state="normal" if available else "disabled")
        self.group_combo.configure(state="readonly" if available and self.catalog else "disabled")
        self.apply.configure(state="normal" if available and selected else "disabled")
        can_test = available and not self.waiting
        self.single_button.configure(state="normal" if can_test and selected else "disabled")
        self.all_button.configure(state="normal" if can_test and self.batch_nodes else "disabled")
        self._mark_nodes()
        self.node_heading.set("系统代理与 TUN 共用节点" if self.client == "system" else
                              f"为 {self.apps[self.client]['name']} 选择节点")
        self.rules_button.configure(state="normal" if available else "disabled")
        self.system_panel.render(self.system, available, self.client == "system")
        self.app_list.render(self.apps, self.states, self.client, available, self.pending_enable, self.observed_routes)

    def show_rules(self, client=None):
        if self.dialog and self.dialog.winfo_exists():
            self.dialog.lift()
        elif self.system["error"]:
            messagebox.showerror(APP_NAME, self.system["error"], parent=self.root)
        elif not self.busy:
            self.dialog = RulesDialog(self.root, self.send, self.apps, self.states, self.system["rules"],
                                      config_dir() / "logs" / LOG_FILENAME, client=client)

    def change_mode(self, mode):
        if self.system["mode"] != mode:
            self.send("system_mode", mode, "正在切换系统代理模式…")

    def toggle_system(self):
        self.select_client("system")
        if self.system["enabled"]:
            self.send("system_disable", None, "正在恢复原 Windows 代理设置…")
            return
        choice = self.system["choice"]
        if self.system["mode"] != "direct" and not choice:
            self.status.set("请先选择系统节点并点击「应用节点」。")
            return
        self.send("system_enable", (choice, False), "正在检查 Windows 设置并启动系统代理…")

    def toggle_tun(self):
        if self.busy or self.stopped or self.closing:
            return
        if self.system.get("tun_enabled"):
            self.system["tun_pending"] = True
            self.send("tun_disable", None, "正在释放 AntiWallTun 网卡和路由…")
            return
        self.select_client("system")
        choice = self.system["choice"]
        if self.system["mode"] != "direct" and not choice:
            self.status.set("请先选择系统与 TUN 共用的节点并点击「应用节点」。")
            return
        mode = {"direct": "直连", "rule": "规则", "global": "全局"}[self.system["mode"]]
        destination = "直接连接" if self.system["mode"] == "direct" else " / ".join(choice)
        try:
            service_mode = tun_service.enabled()
        except (ValueError, OSError) as exc:
            messagebox.showerror(APP_TITLE, str(exc), parent=self.root)
            return
        activation = ("将由已安装的 TUN 服务开启，无需再次授权。" if service_mode else
                      "便携模式将请求 Windows 管理员授权。")
        if not messagebox.askyesno(
                APP_NAME, f"开启 TUN 虚拟网卡？\n\n模式为{mode}，默认出口为{destination}。\n"
                "TUN 会修改本机路由，接管更多程序的 TCP 和 UDP 流量。已开启的应用按进程优先分流。\n"
                "常用私网地址已排除。如有其他内网网段，请先在「设置」里添加。\n\n"
                f"请先关闭其他 VPN 或 TUN。{activation}退出时会释放网卡。",
                parent=self.root, default=messagebox.NO):
            return
        self.system["tun_pending"] = True
        self.send("tun_enable", choice, "正在检查路由并连接 TUN 服务…" if service_mode else
                  "正在检查路由并申请 TUN 的管理员权限…")

    def open_diagnostics(self):
        if self.dialog and self.dialog.winfo_exists():
            self.dialog.lift()
        else:
            self.dialog = DiagnosticView(self.root, self.commands.put, self.client, self.states,
                                         self.observed_routes, self.diagnostic_ips)

    def open_domains(self):
        if self.dialog and self.dialog.winfo_exists():
            self.dialog.lift()
        elif not (self.busy or self.closing or self.stopped):
            self.dialog = DomainView(self.root, history_path(config_dir()), self.apps, self.system,
                                     self.send, self.domain_enabled, self.domain_error)

    def open_log(self):
        path = config_dir() / "logs" / LOG_FILENAME
        if self.log_error:
            messagebox.showwarning(APP_NAME, self.log_error, parent=self.root)
        if self.log_view is None or not self.log_view.winfo_exists():
            self.log_view = LogView(self.root, path)
        else:
            self.log_view.deiconify()
            self.log_view.lift()

    def show_protection(self):
        if self.dialog and self.dialog.winfo_exists():
            self.dialog.lift()
            return
        self.send("protection", None, "正在读取防直连设置…")

    def refresh_quotas(self):
        plain = sum(e["http"] for e in self.subscription_labels)
        allow = plain and messagebox.askyesno("同步订阅额度",
            f"有 {plain} 个 HTTP 订阅，查询时可能明文传输令牌。\n是否包含这些订阅？选「否」只同步其余额度。",
            parent=self.root, default=messagebox.NO)
        self.commands.put(("refresh_traffic", bool(allow)))

    def settings(self, focus_client=None):
        if self.dialog and self.dialog.winfo_exists():
            self.dialog.lift()
            return
        if not (self.closing or self.busy):
            self.dialog = SettingsDialog(
                self.root, self.send, self.system, focus_client,
                options=getattr(self, "extra_options", None),
                subscriptions=getattr(self, "subscription_labels", ()), catalog=getattr(self, "catalog", {}),
                on_change=lambda: self.status.set("TUN 启动方式已更新，下次开启时生效。"))

    def edit_application(self, client=None):
        if client in CLIENT_NAMES:
            self.settings(client)
            return
        if self.dialog and self.dialog.winfo_exists():
            self.dialog.lift()
            return
        if client and self.states[client]["enabled"]:
            self.status.set("请先关闭此应用的代理开关，再编辑应用。")
            return

        def save(name, path, mode):
            if client is None:
                self.send("add_app", (name, path, mode), "正在添加应用…")
            else:
                self.send("edit_app", (client, name, path, mode), "正在保存应用…")

        self.dialog = AppEditor(self.root, self.apps.get(client), save)

    def remove_application(self, client):
        if client in CLIENT_NAMES:
            return
        if self.states[client]["enabled"]:
            self.status.set("请先关闭此应用的代理开关，再从列表移除。")
            return
        name = self.apps[client]["name"]
        if messagebox.askyesno(APP_NAME, f"从 Anti.Wall 移除「{name}」及其节点配置？应用文件会保留。",
                               parent=self.root, default=messagebox.NO):
            self.send("remove_app", client, "正在移除应用…")

    def manage(self):
        if self.dialog and self.dialog.winfo_exists():
            self.dialog.lift()
            return
        self.send("manage", None, "正在读取订阅…")

    def submit_entries(self, entries, refresh_ids=(), download_via=None):
        self.send("save", (entries, tuple(refresh_ids), download_via), "正在验证订阅…")

    def save_update_schedule(self, directory, settings):
        self.commands.put(("schedule", save_schedule(directory, settings)))

    def send(self, command, data, message):
        if self.busy or self.stopped or self.closing:
            return
        self.busy = True
        if command == "enable":
            self.pending_enable = data[0]
        self.controls()
        self.status.set(message)
        self.commands.put((command, data))

    def select_client(self, client):
        if self.busy or self.stopped or self.closing or self.client == client:
            return
        self.client = client
        self.group_combo.current(0)
        self.node_query.set("")  # Refresh both filters together and reveal this client's selection.

    def selected_row(self):
        rows = self.tree.selection()
        if rows:
            return self.row_choices.get(rows[0])
        return None

    def pick_result(self, event=None):
        choice = self.selected_row()
        if choice:
            self.candidates[self.client] = choice
        self.controls()

    def _mark_nodes(self):
        state = self.system if self.client == "system" else self.states[self.client]
        saved = state["choice"]
        active = state["enabled"] or state.get("tun_enabled")
        marks = {}
        if saved in self.rows:
            marks[saved] = "使用中" if active and state.get("mode") != "direct" else "已应用"
        selected = self.selected_row()
        if selected and selected != saved:
            marks[selected] = "待应用"
        for choice in self.node_marks.keys() | marks.keys():
            if self.node_marks.get(choice) != marks.get(choice):
                self.tree.set(self.rows[choice], "state", marks.get(choice, ""))
        self.node_marks = marks

    def refresh_nodes(self, reveal=False):
        filter_group = self.group_combo.get() if self.group_combo.current() > 0 else None
        query = self.node_query.get()
        terms = query.casefold().split()
        self.clear_search.configure(state="normal" if query else "disabled")
        state = self.system if self.client == "system" else self.states[self.client]
        candidate = self.candidates.get(self.client) or state["choice"]
        position = self.tree.yview()[0]
        self.tree.delete(*self.tree.get_children())
        self.rows = {}
        self.row_choices = {}
        self.node_marks = {}
        self.batch_nodes = []
        only_available = self.available_only.get()
        for group, nodes in self.catalog.items():
            if filter_group is not None and group != filter_group:
                continue
            group_name = group.casefold()
            remaining = [term for term in terms if term not in group_name]
            for node in nodes:
                if remaining:
                    name = node.casefold()
                    if not all(term in name for term in remaining):
                        continue
                choice = (group, node)
                # Availability affects display only. A batch can recover hidden nodes.
                self.batch_nodes.append(choice)
                if only_available and not isinstance(self.results.get(choice), int):
                    continue
                row = self.tree.insert("", "end", values=(node, "", group, self.delay_text(choice)),
                                       tags=self.delay_tags(choice))
                self.rows[choice] = row
                self.row_choices[row] = choice
        filtered = bool(terms) or filter_group is not None
        label = "筛选测速" if filtered else "全部测速"
        self.all_button.configure(text=label)
        match_text = f"匹配 {len(self.rows)} 个节点" if self.rows else "没有匹配的节点"
        if not self.rows and self.batch_nodes:
            match_text = "正在检测可用节点…" if self.waiting else f"暂无可用节点，可点击「{label}」补测"
        elif len(self.rows) < len(self.batch_nodes):
            match_text = f"可用 {len(self.rows)} 个，批量测速共 {len(self.batch_nodes)} 个"
        self.node_matches.set(match_text if filtered or only_available else "")
        self.tree.yview_moveto(0 if reveal else position)
        if candidate and tuple(candidate) in self.rows:
            row = self.rows[tuple(candidate)]
            self.tree.selection_set(row)
            if reveal:
                self.tree.see(row)
        self.controls()

    def toggle_client(self, client):
        if self.busy or self.stopped or self.closing:
            return
        self.select_client(client)
        name = self.apps[client]["name"]
        if self.states[client]["enabled"]:
            self.send("disable", client, f"正在关闭 {name} 专用代理…")
            return
        choice = self.states[client]["choice"]
        if not choice:
            self.status.set(f"请先为 {name} 选节点并点击「应用节点」。" if self.catalog else "请先添加订阅。")
            return
        self.send("enable", (client, choice), f"正在开启 {name} 专用代理…")

    def apply_node(self):
        choice = self.selected_row()
        if choice and self.client == "system":
            self.send("system_apply", choice, "正在保存系统代理节点…")
        elif choice:
            self.send("apply", (self.client, choice), f"正在为 {self.apps[self.client]['name']} 保存节点…")

    def launch_client(self, client):
        if self.states[client]["enabled"]:
            self.select_client(client)
            self.send("launch", client, f"正在通过专用端口启动 {self.apps[client]['name']}…")

    def set_catalog(self, event):
        kind, entries, self.catalog, self.states, renames = event[:5]
        self.subscription_labels = [dict(id=e.get("id"), name=e["name"],
                                         http=e.get("kind") == "url" and e.get("source", "").lower().startswith("http://"))
                                    for e in entries if isinstance(e, dict) and "name" in e]
        if kind == "ready":
            self.apps = event[5]
        current_filter = self.group_combo.get() if self.group_combo.current() > 0 else None
        groups = tuple(self.catalog)
        current_filter = renames.get(current_filter, current_filter)
        self.group_combo.configure(values=("全部订阅", *groups))
        self.group_combo.current(1 + groups.index(current_filter) if current_filter in groups else 0)
        notice = ""
        if kind == "ready" and any(self.initial):
            group, node, notice = initial_choice(self.catalog, *self.initial)
            if node:
                self.candidates["antigravity"] = (group, node)
            if group in groups:
                self.group_combo.current(1 + groups.index(group))
        if kind in ("saved", "auto_updated"):
            if kind == "saved":
                self.results.clear()
            else:
                self.results = {key: value for key, value in self.results.items() if key[0] not in event[5]}
            for client, (group, node) in list(self.candidates.items()):
                new_group = renames.get(group, group)
                if node in self.catalog.get(new_group, ()):
                    self.candidates[client] = new_group, node
                else:
                    self.candidates.pop(client)
            if isinstance(self.dialog, SubscriptionDialog) and self.dialog.winfo_exists():
                if kind == "saved":
                    self.dialog.saved(entries, self.catalog, renames)
                elif not self.dialog.pending:
                    self.dialog.auto_updated(entries, self.catalog)
        self.refresh_nodes(reveal=kind != "auto_updated")
        self.update_progress()
        if kind == "auto_updated":
            if not self.busy and not self.route_notice:
                self.status.set(event[-1])
            return
        if len(entries) > len(groups):
            notice = "部分订阅缺少节点文件，可在订阅管理中更新。"
        self.status.set(notice or ("请在订阅管理中添加订阅。" if not groups else
                        ("订阅已保存。" if kind == "saved" else "选中节点后，点击「应用节点」生效。")))

    def delay_text(self, choice):
        if choice in self.waiting:
            return "测速中…"
        value = self.results.get(choice, "未测")
        return f"{value} ms" if isinstance(value, int) else value

    def delay_tags(self, choice):
        return ("unreachable",) if isinstance(self.results.get(choice), str) else ()

    def request_test(self, all_nodes=False):
        if all_nodes:
            choices = self.batch_nodes
        else:
            choice = self.selected_row()
            choices = [choice] if choice else []
        if not choices or self.waiting or self.busy or self.stopped or self.closing:
            return
        self.test_total = len(choices)
        self.waiting = set(choices)
        self.update_rows(choices)
        self.commands.put(("probe", choices))

    def update_progress(self):
        if self.waiting:
            self.progress.set(f"测速 {self.test_total - len(self.waiting)} / {self.test_total}")
        else:
            self.progress.set(f"{len(self.catalog)} 个订阅 · {sum(map(len, self.catalog.values()))} 个节点")

    def update_rows(self, changed):
        self.update_progress()
        # A retest keeps the last completed result until its replacement arrives.
        # Rebuild only when visibility changes, preserving subscription order.
        if self.available_only.get() and (not self.rows or any(
                (choice in self.rows) != isinstance(self.results.get(choice), int) for choice in changed)):
            self.refresh_nodes()
            return
        for choice in changed:
            row = self.rows.get(choice)
            if row:
                self.tree.set(row, "delay", self.delay_text(choice))
                self.tree.item(row, tags=self.delay_tags(choice))
        self.controls()

    def _ensure_tray(self):
        try:
            if self.tray is None:
                self.tray = TrayIcon(self.root, APP_TITLE, self.restore_window, self.close)
            return self.tray.ensure_visible()
        except OSError:
            return False

    def _on_unmap(self, event):
        if event.widget is self.root and not self.closing and not self.hidden_to_tray:
            self.root.after_idle(self._on_minimized)

    def _on_minimized(self):
        if not self.closing and not self.hidden_to_tray and self.root.state() == "iconic":
            self.hide_to_tray(minimized=True)

    def hide_to_tray(self, *, minimized=False):
        if self.closing or self.hidden_to_tray:
            return
        if not self._ensure_tray():
            self.status.set("Windows 通知区域暂时不可用，可从任务栏恢复窗口。")
            if not minimized and messagebox.askyesno(
                    APP_NAME, "Windows 通知区域暂时不可用。要退出选择器并停止专用代理吗？",
                    default=messagebox.NO, parent=self.root):
                self.close()
            return
        self.hidden_to_tray = True
        if self.dialog and self.dialog.winfo_exists():
            self.dialog.grab_release()
            self.dialog.withdraw()
        self.root.withdraw()

    def restore_window(self):
        if self.closing:
            return
        self.hidden_to_tray = False
        if self.root.state() in ("iconic", "withdrawn"):
            self.root.deiconify()
        target = self.root
        if self.dialog and self.dialog.winfo_exists():
            target = self.dialog
            target.deiconify()
            target.grab_set()
        target.lift()
        target.focus_force()

    def _on_destroy(self, event):
        if event.widget is self.root and self.tray is not None:
            self.tray.close()
            self.tray = None

    def close(self):
        if isinstance(self.dialog, SettingsDialog) and self.dialog.winfo_exists():
            self.restore_window()
            if not self.dialog.dismiss():
                return
        if self.stopped:
            self.root.destroy()
        elif not self.closing:
            self.closing = True
            self.controls()
            self.status.set("正在恢复系统设置并停止代理…")
            self.commands.put(("close", None))

    def handle(self, event):
        kind = event[0]
        if kind.startswith("network_"):
            if isinstance(self.dialog, DiagnosticView) and self.dialog.winfo_exists():
                self.dialog.handle(event)
            return
        if kind == "domain_enabled":
            self.domain_enabled = event[1]
            return
        if kind == "domain_health":
            self.domain_error = event[1]
            if isinstance(self.dialog, DomainView) and self.dialog.winfo_exists():
                self.dialog.health.set(event[1])
            return
        if kind == "domain_done" or (kind == "failed" and event[1] in ("domain_enable", "domain_clear", "domain_rule")):
            self.busy = False
            if isinstance(self.dialog, DomainView) and self.dialog.winfo_exists():
                self.dialog.finish(self.system, self.domain_enabled, event[-1])
            self.status.set(event[-1])
            self.controls()
            return
        if kind == "auto_updated":
            self.set_catalog(event)
            return
        if kind == "options_snapshot":
            self.extra_options = event[1:4]
            if event[4]:
                self.busy = False
                self.status.set(event[4])
                if isinstance(self.dialog, SettingsDialog) and self.dialog.winfo_exists():
                    self.dialog.finish_save()
                self.controls()
            return
        if kind == "traffic":
            self.traffic.render(event[1])
            return
        if kind == "system_snapshot":
            _, self.system, message, done = event
            if done:
                self.busy = False
                if isinstance(self.dialog, RulesDialog) and self.dialog.winfo_exists():
                    self.dialog.destroy()
                elif isinstance(self.dialog, DomainView) and self.dialog.winfo_exists():
                    self.dialog.finish(self.system, self.domain_enabled, message)
                elif (isinstance(self.dialog, SettingsDialog) and self.dialog.winfo_exists()
                      and self.dialog.pending == "system_options"):
                    self.dialog.finish_save()
            if message:
                self.status.set(message)
            self.controls()
            return
        if kind == "proxy_conflict":
            self.busy = False
            if not self.hidden_to_tray and messagebox.askyesno(
                    APP_NAME, "Windows 已有代理或 PAC。要临时切换为 Anti.Wall 吗？\n\n"
                    "建议先关闭 Clash 的系统代理，避免两边同时改设置。\n"
                    "关闭 Anti.Wall 系统代理时会恢复之前的设置。", parent=self.root, default=messagebox.NO):
                self.send("system_enable", (event[1], True), "正在接管系统代理…")
            else:
                self.status.set("未接管，原 Windows 代理设置保持不变。")
                self.controls()
            return
        if kind in ("reconnect_notice", "reconnect_warning", "shield_warning"):
            self.status.set(event[1])
            if kind != "reconnect_notice" and not self.closing:
                title = "Anti.Wall · 网络保护" if kind == "shield_warning" else "Anti.Wall · 自动接回"
                if self.hidden_to_tray:
                    if self.tray and self.tray.warn(title, event[1]):
                        return
                    self.restore_window()
                messagebox.showwarning(title, event[1], parent=self.root)
            return
        if kind == "observed_routes":
            self.observed_routes = event[1]
            if isinstance(self.dialog, DiagnosticView) and self.dialog.winfo_exists():
                self.dialog.observe(self.observed_routes)
            previous = self.route_notice
            names = "、".join(f"{self.apps[c]['name']}（{info.alert.text}）"
                             for c, info in self.observed_routes.items() if info.alert and c in self.apps)
            self.route_notice = f"{names} · 发现专用端口外连接，请核对日志。" if names else ""
            if (self.route_notice and self.route_notice != previous) or (previous and self.status.get() == previous):
                self.status.set(self.route_notice)
            self.controls()
            return
        if kind == "log_health":
            self.log_error = event[1]
            self.log_button.configure(text="日志写入异常" if self.log_error else "连接日志")
            return
        if self.pending_enable is not None:
            if (kind == "state" and event[1][self.pending_enable]["enabled"]
                    or kind == "failed" and event[1] == "enable"
                    or kind == "fatal"):
                self.pending_enable = None
        self.busy = self.pending_enable is not None
        if kind in ("ready", "saved"):
            self.set_catalog(event)
        elif kind == "apps_changed":
            self.apps, self.states, selected, notice = event[1:]
            for removed in self.candidates.keys() - self.apps.keys() - {"system"}:
                del self.candidates[removed]
            self.client = selected or (self.client if self.client == "system" or self.client in self.apps else "antigravity")
            if isinstance(self.dialog, AppEditor) and self.dialog.winfo_exists():
                self.dialog.saved()
            elif (isinstance(self.dialog, SettingsDialog) and self.dialog.winfo_exists()
                  and self.dialog.pending == "refresh_paths"):
                self.dialog.finish_save()
            self.refresh_nodes(reveal=True)
            self.status.set(notice)
        elif kind == "state":
            self.states = event[1]
            self.status.set(event[2])
        elif kind == "manager":
            if not self.hidden_to_tray:
                directory = event[4]
                self.dialog = SubscriptionDialog(self.root, event[1], event[2], self.submit_entries,
                                                 catalog=self.catalog, schedule=event[3],
                                                 on_schedule=lambda settings: self.save_update_schedule(directory, settings))
        elif kind == "protection":
            if not self.hidden_to_tray:
                if event[3] == "protection" and not (isinstance(self.dialog, ProtectionDialog) and self.dialog.winfo_exists()):
                    self.dialog = ProtectionDialog(self.root, self.send)
            if isinstance(self.dialog, ProtectionDialog) and self.dialog.winfo_exists():
                self.dialog.render(event[1], event[2])
            self.status.set(event[2] or "防直连设置已读取，可在连接日志中查看校验记录。")
        elif kind == "startup_error":
            self.apps, self.states = event[1:3]
            self.status.set(event[-1])
        elif (kind == "failed" and event[1] in ("system_options", "refresh_paths", "quota_options", "outbound_options")
              and isinstance(self.dialog, SettingsDialog) and self.dialog.winfo_exists()):
            self.dialog.finish_save(event[-1])
            self.status.set(self.dialog.notice.get())
        elif (kind == "failed" and event[1] == "save_rules"
              and isinstance(self.dialog, RulesDialog) and self.dialog.winfo_exists()):
            self.dialog.failed(event[-1])
            self.status.set("设置未保存。")
        elif kind == "failed" and event[1] in ("add_app", "edit_app") and isinstance(self.dialog, AppEditor) and self.dialog.winfo_exists():
            self.dialog.failed(event[-1])
            self.status.set("应用设置未保存。")
        elif kind == "failed" and event[1] == "save" and isinstance(self.dialog, SubscriptionDialog) and self.dialog.winfo_exists():
            self.dialog.failed(event[-1])
            self.status.set("订阅未保存。")
        else:
            if kind == "failed" and event[1] == "probe":
                pending = self.waiting
                self.waiting = set()
                self.update_rows(pending)
            self.status.set(event[-1])
            if not self.hidden_to_tray:
                messagebox.showerror(APP_TITLE, event[-1], parent=self.root)
        self.controls()

    def poll(self):
        changed = []
        while True:
            try:
                event = self.events.get_nowait()
            except Empty:
                break
            if event[0] == "stopped":
                self.stopped = True
                if self.closing:
                    self.root.destroy()
                    return
                self.controls()
                return
            if event[0] == "restore_failed":
                messagebox.showwarning(APP_NAME, "Windows 代理设置未能恢复，请检查系统代理，"
                                       "重新打开本程序会重试恢复。\n" + event[-1], parent=self.root)
                continue
            if event[0] == "tun_stop_failed":
                messagebox.showwarning(APP_NAME, event[-1], parent=self.root)
                continue
            if self.closing:
                continue
            if event[0] == "latency":
                choice, result = event[1:]
                if choice in self.waiting:
                    self.results[choice] = result
                    self.waiting.remove(choice)
                    changed.append(choice)
            else:
                self.handle(event)
        if changed:
            self.update_rows(changed)
        self.root.after(80, self.poll)


def main():
    import sys
    if len(sys.argv) >= 2 and sys.argv[1] == "--tun-service-setup":
        raise SystemExit(tun_service.setup_main(*sys.argv[2:]) if len(sys.argv) == 4 else 11)
    if len(sys.argv) >= 2 and sys.argv[1] == "--tun-worker":
        from antigravity_tun_session import worker_main
        raise SystemExit(worker_main(*sys.argv[2:]) if len(sys.argv) == 5 else 2)
    parser = argparse.ArgumentParser(description=APP_TITLE)
    parser.add_argument("--version", action="version", version=APP_TITLE)
    parser.add_argument("--group", help="预选订阅名称")
    parser.add_argument("--node", help="预选节点名称")
    parser.add_argument("--tray", action="store_true", help="启动后最小化到通知区域")
    args = parser.parse_args()
    set_taskbar_identity()
    root = tk.Tk()
    root.withdraw()
    try:
        release = acquire_window_lock()
    except OSError as exc:
        messagebox.showerror(APP_NAME, str(exc), parent=root)
        root.destroy()
        return
    if release is None:
        if not restore_existing():
            messagebox.showinfo(APP_NAME, "节点选择器已打开，请从任务栏或右下角通知区域切回现有窗口。", parent=root)
        root.destroy()
        return
    try:
        try:
            initialize_config()
        except (ValueError, OSError) as exc:
            messagebox.showerror(APP_NAME, f"无法初始化配置文件夹 {config_dir()}。\n{exc}", parent=root)
            root.destroy()
            return
        initial = (args.group, args.node)
        picker = Picker(root, initial)
        if args.tray and picker._ensure_tray():
            picker.hide_to_tray()
        else:
            root.deiconify()
        try:
            root.mainloop()
        finally:
            picker.commands.put(("close", None))
            picker.worker.join()
    finally:
        release()


if __name__ == "__main__":
    main()
