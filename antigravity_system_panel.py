"""Controls for the independent Windows proxy, sharing the main node picker."""

import tkinter as tk
from tkinter import ttk

from antigravity_brand import ICON_PATH
from antigravity_system import MODES, SYSTEM_PORT


class SystemPanel(ttk.Frame):
    def __init__(self, parent, choose, toggle, change_mode, options):
        super().__init__(parent, padding=(12, 8), style="Panel.TFrame")
        self.columnconfigure(3, weight=1)
        title = ttk.Label(self, text="系统代理", style="Section.TLabel", cursor="hand2")
        title.grid(row=0, column=0, sticky="w")
        self.switch = tk.Canvas(self, width=42, height=22, bd=0, bg="white", highlightthickness=1,
                                highlightbackground="white", highlightcolor="#1765c1", takefocus=1)
        self.switch.grid(row=0, column=1, padx=(8, 5))
        self.track = self.switch.create_line(11, 11, 30, 11, width=18, capstyle="round")
        self.thumb = self.switch.create_oval(4, 4, 18, 18, fill="white", outline="white")
        self.state_label = ttk.Label(self, width=13, cursor="hand2")
        self.state_label.grid(row=0, column=2, sticky="w")
        self.node = ttk.Label(self, width=1, anchor="w", cursor="hand2")
        self.node.grid(row=0, column=3, sticky="ew", padx=(4, 8))
        self.pick = ttk.Button(self, text="选择节点", width=7, command=choose)
        self.pick.grid(row=0, column=4, padx=(0, 15))
        self.modes = {}
        for i, (mode, text) in enumerate(MODES.items()):
            button = ttk.Button(self, text=text, width=4, command=lambda m=mode: change_mode(m))
            button.grid(row=0, column=i+5, padx=1)
            self.modes[mode] = button
        self.options = ttk.Button(self, text="选项", width=5, command=options)
        self.options.grid(row=0, column=8, padx=(12, 0))
        self.available = False
        for widget in (title, self.node, self.state_label):
            widget.bind("<Button-1>", lambda event: choose() if self.available else None)
        for key in ("<Button-1>", "<Return>", "<space>"):
            self.switch.bind(key, lambda event: toggle() if self.available else None)

    def render(self, state, available, selected):
        self.available = available and not state.get("error")
        enabled, choice = state["enabled"], state["choice"]
        label = "已开启" if enabled else "已关闭"
        if state.get("error"):
            label = "配置异常"
        self.state_label.configure(text=f"{label} · {SYSTEM_PORT}", foreground="#11744d" if enabled else "#596f86")
        self.node.configure(text="  /  ".join(reversed(choice)) if choice else "未选择系统节点",
                            foreground="#13558e" if selected else "#12345a")
        self.switch.configure(cursor="hand2" if self.available else "arrow")
        self.switch.itemconfigure(self.track, fill="#176bc4" if enabled else "#93a5b9")
        x = 30 if enabled else 11
        self.switch.coords(self.thumb, x - 7, 4, x + 7, 18)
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
        ttk.Label(body, text=f"127.0.0.1:{SYSTEM_PORT}   ·   仅影响使用 Windows 系统代理的程序",
                  style="Muted.TLabel").pack(anchor="w", pady=(4, 12))
        self.flags = {}
        for key, text in (("autostart", "登录 Windows 后启动 Anti.Wall 并收起至托盘"),
                          ("auto_enable", "启动 Anti.Wall 时开启系统代理（已有其他代理时跳过）"),
                          ("domestic", "规则模式下，未匹配自定义规则的国内域名和国内 IP 直连")):
            var = tk.BooleanVar(self, value=state[key])
            self.flags[key] = var
            ttk.Checkbutton(body, text=text, variable=var).pack(anchor="w", pady=4)
        ttk.Separator(body).pack(fill="x", pady=12)
        ttk.Label(body, text="额外直连的内网地址", style="Section.TLabel").pack(anchor="w")
        ttk.Label(body, text="每行一个域名或 IP。域名包含子域名，例如 corp.example。\n"
                  "本机和常用私网地址已内置。直连例外优先于域名规则和全局模式。",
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
