"""Application-local network checks. No probes or changes until the user asks."""
from datetime import datetime
import tkinter as tk
from tkinter import ttk

from antigravity_brand import ICON_PATH
from antigravity_clients import CLIENT_NAMES
from antigravity_diagnostics import Reading, SERVICES

_COLORS = {"info": "#346391", "ok": "#00744c", "warn": "#975405", "bad": "#b5231b"}
_ROWS = {"udp": "应用 UDP", "site": "", "api": "", "reference": "Cloudflare 参考出口",
         "ipv6": "代理访问 IPv6", "dns": "代理 DNS 解析出口", "score": "第三方 IP 评分"}


def process_reading(info):
    if not info or info.sampling_failed:
        return Reading("尚未取得进程连接快照")
    if info.alert:
        return Reading(info.alert.text + "，请在「连接日志」核对路径", "warn" if info.alert.check_only else "bad")
    if info.recovery:
        return Reading(info.recovery, "warn")
    if info.connected:
        return Reading("观察到应用连入专用端口", "ok")
    return Reading("当前未观察到应用连接，仍可单独测试节点")


class DiagnosticView(tk.Toplevel):
    def __init__(self, owner, send, client, states, observed, last_ips):
        super().__init__(owner)
        self.withdraw()
        self.title("Anti.Wall · 网络诊断")
        self.iconbitmap(str(ICON_PATH))
        self.transient(owner)
        self.resizable(False, False)
        self.send, self.states, self.observed, self.last_ips = send, states, observed, last_ips
        self.client = client if client in SERVICES else "claude"
        self.tickets, self.results, self.messages = {}, {}, {}
        self.shields, self.saving = {}, None
        self.dns = {c: tk.BooleanVar(self) for c in SERVICES}
        self.risk = {c: tk.BooleanVar(self) for c in SERVICES}
        self.intent = {c: tk.BooleanVar(self) for c in SERVICES}

        box = ttk.Frame(self, padding=(16, 13))
        box.pack(fill="both", expand=True)
        top = ttk.Frame(box)
        top.pack(fill="x")
        ttk.Label(top, text="网络诊断", style="Heading.TLabel").pack(side="left", padx=(0, 20))
        self.tabs = {}
        for key in SERVICES:
            tab = ttk.Button(top, text=CLIENT_NAMES[key], width=13, command=lambda k=key: self.select(k))
            tab.pack(side="left", padx=(0, 5))
            self.tabs[key] = tab
        self.run_button = ttk.Button(top, style="Primary.TButton", width=12, command=self.start_stop)
        self.run_button.pack(side="right")

        self.route = ttk.Label(box, style="Active.TLabel", width=1)
        self.route.pack(fill="x", pady=(10, 6))
        grid = ttk.Frame(box, padding=(10, 5), style="Panel.TFrame")
        grid.pack(fill="x")
        grid.columnconfigure(1, weight=1)
        self.names, self.values = {}, {}
        for row, (key, title) in enumerate({"tcp": "应用 TCP", **_ROWS}.items()):
            label = ttk.Label(grid, text=title, width=40, style="Muted.TLabel")
            label.grid(row=row, column=0, sticky="w", pady=3)
            self.names[key] = label
            self.values[key] = ttk.Label(grid, width=62)
            self.values[key].grid(row=row, column=1, sticky="ew", pady=3)
        opts = ttk.Frame(box)
        opts.pack(fill="x", pady=(8, 5))
        self.dns_box = ttk.Checkbutton(opts, text="检测 DNS")
        self.dns_box.pack(side="left")
        self.risk_box = ttk.Checkbutton(opts, text="查询 IP 评分")
        self.risk_box.pack(side="left", padx=(12, 20))
        ttk.Label(opts, text="选中后，检测时会通过本应用节点访问 ip.net.coffee。", style="Muted.TLabel").pack(side="left")
        self.notice = ttk.Label(box, width=1)
        self.notice.pack(fill="x", pady=(0, 9))

        panel = ttk.Frame(box, style="Panel.TFrame", padding=(10, 8))
        panel.pack(fill="x")
        buttons = ttk.Frame(panel)
        buttons.pack(fill="x")
        self.shield_box = ttk.Checkbutton(buttons, text="DNS / UDP 保护", command=self.render_shield)
        self.shield_box.pack(side="left")
        self.shield_state = ttk.Label(buttons)
        self.shield_state.pack(side="left", padx=12)
        self.save_button = ttk.Button(buttons, text="应用保护", command=self.save)
        self.save_button.pack(side="right")
        ttk.Label(panel, style="Muted.TLabel", text=(
            "仅拦截该应用及已识别组件的公网 UDP 和直连 DNS 端口，保留常用内网。原防直连独立生效。\n"
            "开启时按需授权，关闭该代理或退出工具即撤销临时规则。请完全退出客户端，再从应用列表启动。\n"
            "系统共享 DNS、HTTPS 加密 DNS 和独立插件可能不受此保护。"
        )).pack(anchor="w", pady=(4, 0))
        footer = ttk.Frame(box)
        footer.pack(fill="x", pady=(10, 0))
        ttk.Label(footer, style="Muted.TLabel", text="仅测专用代理，无法代表浏览器、所有进程或账号状态。").pack(side="left")
        self.close_button = ttk.Button(footer, text="关闭", command=self.dismiss)
        self.close_button.pack(side="right")

        self.protocol("WM_DELETE_WINDOW", self.dismiss)
        self.bind("<Escape>", lambda _: self.dismiss())
        self.bind("<Destroy>", self._destroyed, add="+")
        self.select(self.client)
        self.send(("network_view", True))
        self.update_idletasks()
        x = max(0, owner.winfo_rootx() + (owner.winfo_width() - self.winfo_reqwidth()) // 2)
        y = max(0, owner.winfo_rooty() + (owner.winfo_height() - self.winfo_reqheight()) // 2)
        self.geometry(f"+{x}+{y}")
        self.deiconify()
        self.grab_set()

    def _destroyed(self, event):
        if event.widget is self:
            self.send(("network_view", False))

    def dismiss(self):
        if not self.saving:
            self.destroy()

    def show(self, key, reading):
        self.values[key].configure(text=reading.text, foreground=_COLORS[reading.level])

    def observe(self, observed):
        self.observed = observed
        self.show("tcp", process_reading(observed.get(self.client)))

    def render_shield(self):
        key = self.client
        state = self.shields.get(key)
        disabled = self.saving is not None or state is None or key in self.tickets
        self.shield_box.configure(variable=self.intent[key], state="disabled" if disabled else "normal")
        self.close_button.configure(state="disabled" if self.saving else "normal")
        self.save_button.configure(state="disabled" if disabled else "normal")
        if self.saving == key:
            label = "正在应用，请留意 Windows 授权提示…"
        elif not state:
            label = "读取中…"
        elif self.intent[key].get() != state["enabled"]:
            label = "待应用" if self.intent[key].get() else "待取消"
        elif state["error"]:
            label = state["error"]
        elif state["active"]:
            label = "公网端口拦截已生效"
        elif state["enabled"]:
            label = "已保存，等待开启专用代理"
        else:
            label = "未启用"
        live = state and state["active"] and not self.saving and self.intent[key].get()
        color = "warn" if state and state["error"] else "ok" if live else "info"
        self.shield_state.configure(text=label, foreground=_COLORS[color])
        self.save_button.configure(text="重新校验" if state and state["enabled"] and self.intent[key].get()
                                   else "取消保护" if not self.intent[key].get() and state and state["enabled"]
                                   else "应用保护")
        if state and not state["enabled"] and not self.intent[key].get():
            self.save_button.configure(state="disabled")

    def select(self, client):
        self.client = client
        running = client in self.tickets
        for key, tab in self.tabs.items():
            tab.configure(style="Primary.TButton" if key == client else "TButton",
                          text=CLIENT_NAMES[key] + (" …" if key in self.tickets else ""))
        state = self.states[client]
        enabled = state["enabled"]
        node = " / ".join(state["choice"]) if state["choice"] else "未选择节点"
        self.route.configure(text=f"127.0.0.1:{state['port']}    ·    {node}    ·    " + ("已开启" if enabled else "未开启"))
        self.run_button.configure(text="停止检测" if running else "开始检测",
                                  state="normal" if running or (enabled and not self.saving) else "disabled")
        for box, values in ((self.dns_box, self.dns), (self.risk_box, self.risk)):
            box.configure(variable=values[client], state="disabled" if running else "normal")
        self.observe(self.observed)
        self.names["site"].configure(text=SERVICES[client][0])
        self.names["api"].configure(text=SERVICES[client][1])
        self.names["score"].configure(text="第三方 IP 评分 · " + ("参考出口" if client == "antigravity" else "主站出口"))
        for key in _ROWS:
            default = Reading("未选择" if key in ("dns", "score") else "待检测")
            self.show(key, self.results.get(client, {}).get(key, default))
        hint = ("Google 接口只测 HTTPS，参考出口来自 Cloudflare。" if client == "antigravity"
                else "分别检测主站和 API 的出口，结果仅保留在本次运行中。")
        note = self.messages.get(client, Reading("仅使用专用端口，不调用模型。" + hint
                                                if enabled else "请在应用列表开启专用代理，检测不会改用本机网络。"))
        self.notice.configure(text=note.text, foreground=_COLORS[note.level])
        self.render_shield()

    def save(self):
        self.saving = self.client
        self.select(self.client)
        self.send(("network_save", (self.client, self.intent[self.client].get())))

    def start_stop(self):
        key = self.client
        if key in self.tickets:
            self.tickets.pop(key)
            self.results.pop(key, None)
            self.messages[key] = Reading("已停止检测。")
            self.send(("network_stop", key))
        else:
            token = self.tickets[key] = object()
            dns, risk = self.dns[key].get(), self.risk[key].get()
            self.results[key] = {k: Reading("检测中…") for k in _ROWS
                                 if (dns or k != "dns") and (risk or k != "score")}
            self.messages[key] = Reading("正在核验专用端口和已应用节点…")
            self.send(("network_start", (key, token, dns, risk)))
        self.select(key)

    def handle(self, event):
        kind = event[0]
        if kind == "network_state":
            _, shields, states = event
            for key in SERVICES:
                if key not in self.shields:
                    self.intent[key].set(shields[key]["enabled"])
                if states[key] != self.states[key]:
                    self.results.pop(key, None)
                    self.tickets.pop(key, None)
                    self.messages.pop(key, None)
            self.shields, self.states = shields, states
            self.select(self.client)
            return
        key = event[1]
        if kind == "network_saved":
            _, _, self.shields, error = event
            self.saving = None
            self.intent[key].set(self.shields[key]["enabled"])
            if not error:
                self.results.pop(key, None)
            self.messages[key] = Reading(error, "bad") if error else Reading(
                "保护设置已保存。请完全退出对应应用，再从 Anti.Wall 启动，使新的启动参数生效。")
            self.select(key)
            return
        if key not in self.tickets or event[2] is not self.tickets[key]:
            return
        if kind == "network_row":
            self.results[key][event[3]] = event[4]
            self.messages[key] = Reading("通过专用代理检测中，可切换应用或随时停止。")
            if key == self.client:
                self.show(event[3], event[4])
                self.notice.configure(text=self.messages[key].text)
            return
        if kind == "network_done":
            _, _, _, ip, error = event
            self.tickets.pop(key)
            if error:
                self.results.pop(key, None)
                self.messages[key] = Reading(error, "bad")
            else:
                stamp = datetime.now().strftime("%H:%M:%S")
                note = Reading(f"{stamp} 已完成。HTTP 响应仅表示可达，DNS 结果只代表本次探测。")
                previous = self.last_ips.get(key)
                if ip:
                    self.last_ips[key] = ip
                    api_ip = self.results[key]["api"].ip
                    if api_ip and api_ip != ip:
                        note = Reading(f"{stamp} 主站和 API 观测到不同出口，可能与节点分流或双栈有关，请核对代理链。", "warn")
                    if previous and ip != previous:
                        label = "参考" if key == "antigravity" else "主站"
                        note = Reading(f"{stamp} {label}出口较上次变化，上次为 {previous}", "warn")
                self.messages[key] = note
            self.select(self.client)
