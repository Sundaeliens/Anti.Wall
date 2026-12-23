"""Settings pages for outbound adapters and quota requests."""

import tkinter as tk
from tkinter import ttk

from antigravity_outbound import adapters, DEFAULT_OUTBOUND
from antigravity_traffic import DEFAULT_QUOTA, validate_quota


class OutboundPanel(ttk.Frame):
    def __init__(self, parent, settings, current=""):
        super().__init__(parent, padding=(14, 12))
        self.columnconfigure(0, weight=1)
        options = settings or DEFAULT_OUTBOUND
        self.enabled = tk.BooleanVar(self, options["enabled"])
        self.detect = tk.BooleanVar(self, options["detect_virtual"])
        self.stop = tk.BooleanVar(self, options["stop_on_loss"])
        ttk.Checkbutton(self, text="独立网络出口", variable=self.enabled, command=self._toggle).grid(
            row=0, column=0, sticky="w")
        ttk.Label(self, text="订阅节点的出站网卡", style="Muted.TLabel").grid(
            row=1, column=0, sticky="w", pady=(10, 3))
        self.combo = ttk.Combobox(self, state="readonly", width=36)
        self.combo.grid(row=2, column=0, sticky="ew", padx=(0, 8))
        ttk.Button(self, text="重新检测", width=9, command=self.refresh).grid(row=2, column=1)
        self.status = ttk.Label(self, style="Muted.TLabel", wraplength=475)
        self.status.grid(row=3, column=0, columnspan=2, sticky="w", pady=(6, 8))
        self.current = current
        self.keys = [options["adapter"]]
        self.refresh()
        ttk.Checkbutton(self, text="检测其他正在接管流量的虚拟网卡", variable=self.detect).grid(
            row=4, column=0, columnspan=2, sticky="w", pady=4)
        self.fail = ttk.Checkbutton(self, text="出站网卡失效时停止代理", variable=self.stop)
        self.fail.grid(row=5, column=0, columnspan=2, sticky="w", pady=4)
        ttk.Separator(self).grid(row=6, column=0, columnspan=2, sticky="ew", pady=12)
        ttk.Label(self, wraplength=475, justify="left", style="Muted.TLabel",
                  text="指定应用、系统代理及 TUN 的订阅节点出口，不修改 Windows 路由、直连规则或系统 DNS。\n"
                       "自动选择在开启时确定，运行中不换卡。更换出口前须关闭所有代理。"
                       "停止共享入口后，其他应用仍按 Windows 的网络设置连接。").grid(
            row=7, column=0, columnspan=2, sticky="w")
        self._toggle()

    def _toggle(self):
        self.combo.configure(state="readonly" if self.enabled.get() else "disabled")
        self.fail.state(["!disabled" if self.enabled.get() else "disabled"])

    def refresh(self):
        selected = self.keys[max(0, self.combo.current())]
        try:
            physical, virtual = adapters()
            summary = ("检测到物理网卡    " + physical[0].name if physical else "未找到有外网路由的物理网卡")
            if virtual:
                summary += f"    ·    其他虚拟网卡 {len(virtual)} 个"
        except (OSError, ValueError, AttributeError):
            physical, summary = [], "无法读取网卡，请稍后重试。"
        if self.current:
            summary = "当前绑定    " + self.current + "\n" + summary
        self.status.configure(text=summary)
        self.keys = [""] + [a.key for a in physical]
        labels = ["自动选择物理网卡"] + [a.name for a in physical]
        if selected not in self.keys:
            self.keys.append(selected)
            labels.append("原网卡不可用 · 请重新选择")
        self.combo.configure(values=labels)
        self.combo.current(self.keys.index(selected))

    def values(self):
        return dict(enabled=self.enabled.get(), adapter=self.keys[self.combo.current()],
                    detect_virtual=self.detect.get(), stop_on_loss=self.stop.get())


class QuotaPanel(ttk.Frame):
    def __init__(self, parent, settings, subscriptions, catalog):
        super().__init__(parent, padding=(14, 12))
        self.columnconfigure(1, weight=1)
        options = settings or DEFAULT_QUOTA
        self.enabled = tk.BooleanVar(self, options["enabled"])
        self.minutes = tk.StringVar(self, str(options["minutes"]))
        self.allow = tk.BooleanVar(self, options["allow_http"])
        ttk.Checkbutton(self, text="自动同步订阅额度", variable=self.enabled, command=self._toggle).grid(
            row=0, column=0, columnspan=2, sticky="w")
        ttk.Label(self, text="同步间隔").grid(row=1, column=0, sticky="w", pady=12, padx=(0, 18))
        line = ttk.Frame(self)
        line.grid(row=1, column=1, sticky="w")
        self.interval = ttk.Spinbox(line, textvariable=self.minutes, from_=1, to=1440, width=8)
        self.interval.pack(side="left")
        ttk.Label(line, text="分钟（1 至 1440）", style="Muted.TLabel").pack(side="left", padx=9)
        ttk.Label(self, text="查询方式").grid(row=2, column=0, sticky="w", pady=6)
        self.vias = ["system", "local"]
        labels = ["跟随系统网络设置", "本机网络（忽略系统 HTTP 代理）"]
        for entry in subscriptions:
            for node in catalog.get(entry["name"], ()):
                labels.append(entry["name"] + "  /  " + node)
                self.vias.append(dict(subscription=entry["id"], node=node))
        if options["via"] not in self.vias:
            labels.append("原节点已不可用 · 不会自动改走本机网络")
            self.vias.append(options["via"])
        self.route = ttk.Combobox(self, values=labels, state="readonly", width=38)
        self.route.grid(row=2, column=1, sticky="ew")
        self.route.current(self.vias.index(options["via"]))
        ttk.Label(self, style="Muted.TLabel", wraplength=475, justify="left",
                  text="手动和自动查询使用同一方式。指定节点失效时仅保留缓存。"
                       "从 Clash 导入的订阅只读取本机记录。关闭自动同步不会停止本地流量统计或定时更新节点。").grid(
            row=3, column=0, columnspan=2, sticky="w", pady=10)
        ttk.Separator(self).grid(row=4, column=0, columnspan=2, sticky="ew", pady=7)
        self.http = ttk.Checkbutton(self, text="允许自动查询明文 HTTP 订阅的额度", variable=self.allow)
        self.http.grid(row=5, column=0, columnspan=2, sticky="w", pady=5)
        count = sum(e["http"] for e in subscriptions)
        ttk.Label(self, text=f"当前 {count} 个 HTTP 订阅。明文链接可能泄露令牌，建议使用 HTTPS。",
                  foreground="#98500a" if count else "#346391", wraplength=475).grid(
            row=6, column=0, columnspan=2, sticky="w")
        self._toggle()

    def _toggle(self):
        for widget in (self.interval, self.http):
            widget.state(["!disabled" if self.enabled.get() else "disabled"])

    def values(self):
        return dict(enabled=self.enabled.get(), minutes=self.minutes.get().strip(),
                    via=self.vias[self.route.current()], allow_http=self.allow.get())

    def validated(self):
        values = self.values()
        if values["minutes"].isdecimal() and len(values["minutes"]) <= 4:
            values["minutes"] = int(values["minutes"])
        return validate_quota(values)
