"""Windows proxy and virtual adapter controls sharing the main node picker."""

import tkinter as tk
from tkinter import ttk

from antigravity_brand import ICON_PATH
from antigravity_system import MODES, SYSTEM_PORT


class _Switch(tk.Canvas):
    def __init__(self, parent, command):
        super().__init__(parent, width=42, height=22, bd=0, bg="white", highlightthickness=1,
                         highlightbackground="white", highlightcolor="#1765c1", takefocus=1)
        self.available = False
        self.track = self.create_line(11, 11, 30, 11, width=18, capstyle="round")
        self.thumb = self.create_oval(4, 4, 18, 18, fill="white", outline="white")
        for key in ("<Button-1>", "<Return>", "<space>"):
            self.bind(key, lambda event: command() if self.available else None)

    def render(self, enabled, available, pending=False):
        self.available = available and not pending
        self.configure(cursor="hand2" if self.available else "arrow")
        self.itemconfigure(self.track, fill="#bd7b1b" if pending else "#176bc4" if enabled else "#93a5b9")
        x = 30 if enabled else 11
        self.coords(self.thumb, x - 7, 4, x + 7, 18)


class SystemPanel(ttk.Frame):
    def __init__(self, parent, choose, toggle, change_mode, options, toggle_tun=None):
        super().__init__(parent, padding=(12, 5), style="Panel.TFrame")
        self.columnconfigure(5, weight=1)
        # Preserve space for the shared node at 125–150% in the fixed-width window.
        compact = self.winfo_fpixels("1i") > 110
        heading = ("Microsoft YaHei UI", 9 if compact else 10, "bold")
        title = ttk.Label(self, text="系统代理", font=heading, cursor="hand2")
        title.grid(row=0, column=0, sticky="w")
        self.state_label = ttk.Label(self, width=12, font=("Microsoft YaHei UI", 9), cursor="hand2")
        self.state_label.grid(row=1, column=0, sticky="w")
        self.switch = _Switch(self, toggle)
        self.switch.grid(row=0, column=1, rowspan=2, padx=(3, 9))
        self.tun_switch = None
        if toggle_tun is not None:
            ttk.Separator(self, orient="vertical").grid(row=0, column=2, rowspan=2, sticky="ns", padx=(0, 12))
            ttk.Label(self, text="TUN 虚拟网卡", font=heading).grid(
                row=0, column=3, sticky="w")
            self.tun_state_label = ttk.Label(self, font=("Microsoft YaHei UI", 9))
            self.tun_state_label.grid(row=1, column=3, sticky="w")
            self.tun_switch = _Switch(self, toggle_tun)
            self.tun_switch.grid(row=0, column=4, rowspan=2, padx=(6, 12))
        self.node = ttk.Label(self, width=1, anchor="w", cursor="hand2", font=heading)
        self.node.grid(row=0, column=5, sticky="ew", padx=(4, 8))
        self.group = ttk.Label(self, width=1, cursor="hand2", style="Muted.TLabel", font=("Microsoft YaHei UI", 9))
        self.group.grid(row=1, column=5, sticky="ew", padx=(4, 8))
        self.pick = ttk.Button(self, text="选择节点", width=7, command=choose)
        self.pick.grid(row=0, column=6, rowspan=2, padx=(0, 12))
        self.modes = {}
        for i, (mode, text) in enumerate(MODES.items()):
            button = ttk.Button(self, text=text, width=4, command=lambda m=mode: change_mode(m))
            button.grid(row=0, column=i+7, rowspan=2, padx=1)
            self.modes[mode] = button
        self.options = ttk.Button(self, text="选项", width=5, command=options)
        self.options.grid(row=0, column=10, rowspan=2, padx=(12, 0))
        if compact:
            for button in (self.pick, *self.modes.values(), self.options):
                button.configure(width=-1, padding=(6, 5))
        self.available = False
        for widget in (title, self.node, self.group, self.state_label):
            widget.bind("<Button-1>", lambda event: choose() if self.available else None)

    def render(self, state, available, selected):
        self.available = available and not state.get("error")
        enabled, choice = state["enabled"], state["choice"]
        label = "已开启" if enabled else "已关闭"
        self.state_label.configure(text="配置异常" if state.get("error") else f"{label} · {SYSTEM_PORT}",
                                   foreground="#11744d" if enabled else "#596f86")
        self.switch.render(enabled, self.available)
        if self.tun_switch is not None:
            tun_enabled = state.get("tun_enabled", False)
            pending = state.get("tun_pending", False)
            self.tun_switch.render(tun_enabled, self.available, pending)
            if pending:
                self.tun_state_label.configure(text="正在关闭" if tun_enabled else "正在开启", foreground="#915708")
            else:
                self.tun_state_label.configure(text="已开启" if tun_enabled else "已关闭",
                                               foreground="#11744d" if tun_enabled else "#596f86")
        self.node.configure(text=choice[1] if choice else "未选择系统节点",
                            foreground="#13558e" if selected else "#12345a")
        self.group.configure(text=choice[0] if choice else "点击选择节点")
        active = "normal" if self.available else "disabled"
        self.pick.configure(state=active, style="Primary.TButton" if selected else "TButton")
        for key, button in self.modes.items():
            button.configure(state=active, style="Primary.TButton" if state["mode"] == key else "TButton")
        self.options.configure(state=active)


class SystemOptions(tk.Toplevel):
    def __init__(self, owner, submit, state):
        super().__init__(owner)
        self.title("系统代理选项")
        self.iconbitmap(str(ICON_PATH))
        self.transient(owner)
        self.resizable(False, False)
        self.submit = submit
        body = ttk.Frame(self, padding=18)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text="系统代理选项", style="Heading.TLabel").pack(anchor="w")
        ttk.Label(body, text=f"Windows 系统代理端口为 127.0.0.1:{SYSTEM_PORT}，可与 TUN 分别开关。\n"
                  "TUN 仅手动开启，与系统代理共用节点、模式和内网例外。\n"
                  "系统入口优先应用生效的域名规则，再按已开启应用的路径分流。\n"
                  "直连模式仍保留应用分流。使用同一程序路径的其他工具也会受影响。",
                  style="Muted.TLabel").pack(anchor="w", pady=(4, 12))
        self.flags = {}
        for key, text in (("autostart", "登录 Windows 后启动 Anti.Wall 并收起至托盘"),
                          ("auto_enable", "启动 Anti.Wall 时开启系统代理（已有其他代理时跳过）"),
                          ("domestic", "规则模式下，未匹配域名和应用规则的国内域名和国内 IP 直连")):
            var = tk.BooleanVar(self, value=state[key])
            self.flags[key] = var
            ttk.Checkbutton(body, text=text, variable=var).pack(anchor="w", pady=4)
        ttk.Separator(body).pack(fill="x", pady=12)
        ttk.Label(body, text="额外直连的内网地址", style="Section.TLabel").pack(anchor="w")
        ttk.Label(body, text="每行一个域名、IP 或 CIDR 网段，如 corp.example 或 10.1.0.0/16。\n"
                  "域名包含子域名。本机和常用私网地址已内置，例外在全局模式下仍生效。",
                  style="Muted.TLabel").pack(anchor="w", pady=(4, 7))
        self.text = tk.Text(body, width=51, height=5, wrap="none", relief="flat", highlightthickness=1,
                            highlightbackground="#bad7f5", font=("Microsoft YaHei UI", 10), padx=6, pady=5)
        self.text.pack(fill="x")
        self.text.insert("1.0", "\n".join(state["bypass"]))
        ttk.Label(body, text="关闭系统代理或退出程序时恢复原设置。最小化到托盘会继续运行。",
                  style="Muted.TLabel").pack(anchor="w", pady=(8, 4))
        self.status = ttk.Label(body, text="", foreground="#a33428", wraplength=455)
        self.status.pack(fill="x")
        self.save = ttk.Button(body, text="保存选项", style="Primary.TButton", command=self.commit)
        self.save.pack(side="right", pady=(6, 0))
        ttk.Button(body, text="取消", command=self.destroy).pack(side="right", padx=7, pady=(6, 0))
        self.grab_set()

    def commit(self):
        self.save.configure(state="disabled")
        data = {key: value.get() for key, value in self.flags.items()}
        data["bypass"] = [s.strip() for s in self.text.get("1.0", "end").splitlines() if s.strip()]
        self.submit("system_options", data, "正在保存系统选项…")

    def failed(self, message):
        self.status.configure(text=message)
        self.save.configure(state="normal")
