"""Optional TUN service controls in the portable settings window."""

from queue import Empty, Queue
from threading import Thread
import tkinter as tk
from tkinter import messagebox, ttk

import antigravity_tun_service as service


_ACTIONS = {
    "install": ("安装服务", "安装 Anti.Wall 的 Windows 服务并切换到服务模式？"),
    "repair": ("修复服务", "修复 Anti.Wall 的 Windows 服务并切换到服务模式？"),
    "uninstall": ("卸载服务", "卸载 Anti.Wall 的 Windows 服务并恢复便携模式？"),
}


def _request(results, operation, args):
    # The worker never calls Tk, including when the user cancels UAC.
    try:
        state = operation(*args)
    except Exception as exc:
        results.put((None, str(exc) or "操作失败，请刷新服务状态。"))
    else:
        results.put((state, ""))


class ServicePanel(ttk.Frame):
    def __init__(self, parent, *, tun_active, on_change):
        super().__init__(parent, style="Panel.TFrame", padding=(12, 10))
        self.on_change = on_change
        self.tun_active = tun_active
        self.busy = False
        self._status = None
        self._timer = None
        self._results = Queue()
        self.columnconfigure(0, weight=1)

        heading = ttk.Frame(self)
        heading.grid(row=0, column=0, sticky="ew")
        ttk.Label(heading, text="TUN 启动方式", style="Section.TLabel").pack(side="left")
        self.mode = tk.StringVar(self, value="")
        self.modes = {}
        for key, title in (("portable", "便携模式"), ("service", "服务模式")):
            radio = ttk.Radiobutton(heading, text=title, variable=self.mode, value=key,
                                    command=self._select)
            radio.pack(side="left", padx=(16, 0))
            self.modes[key] = radio
        ttk.Label(heading, text="切换后自动保存", style="Muted.TLabel").pack(side="right", padx=(12, 0))

        row = ttk.Frame(self)
        row.grid(row=1, column=0, sticky="ew", pady=(10, 4))
        row.columnconfigure(1, weight=1)
        ttk.Label(row, text="服务状态", style="Muted.TLabel").grid(row=0, column=0, padx=(0, 10))
        self.status = ttk.Label(row, width=1)
        self.status.grid(row=0, column=1, sticky="ew")
        self.version = ttk.Label(row, text="版本  —", style="Muted.TLabel")
        self.version.grid(row=0, column=2, padx=(8, 0))
        self.notice = ttk.Label(self, style="Muted.TLabel", width=1)
        self.notice.grid(row=2, column=0, sticky="ew", pady=(0, 9))
        for label in (self.status, self.notice):
            label.bind("<Configure>", lambda event: event.widget.configure(wraplength=event.width))

        actions = ttk.Frame(self)
        actions.grid(row=3, column=0, sticky="ew")
        self.buttons = {}
        for key, (title, _) in _ACTIONS.items():
            button = ttk.Button(actions, text=title, width=8, command=lambda k=key: self._manage(k))
            button.pack(side="left", padx=(0, 6))
            self.buttons[key] = button
        self.refresh = ttk.Button(actions, text="刷新", width=5, command=self._refresh)
        self.refresh.pack(side="right")
        self._refresh()

    def _controls(self):
        available = not self.busy and not self.tun_active and self._status is not None
        installed = available and self._status["installed"]
        ready = installed and self._status["ready"]
        self.refresh.configure(state="disabled" if self.busy else "normal")
        self.modes["portable"].configure(state="normal" if available else "disabled")
        self.modes["service"].configure(state="normal" if ready else "disabled")
        for key, button in self.buttons.items():
            allowed = available and (not installed if key == "install" else installed)
            primary = allowed and not ready and key in ("install", "repair")
            button.configure(state="normal" if allowed else "disabled",
                             style="Primary.TButton" if primary else "TButton")

    def _refresh(self):
        self._start("正在读取服务状态…", service.status)

    def _select(self):
        if self.mode.get() == self._saved_mode():
            return
        self._start("正在保存启动方式…", service.select, self.mode.get() == "service")

    def _manage(self, action):
        if self.busy or self.tun_active:
            return
        label, question = _ACTIONS[action]
        detail = ("之后每次开启 TUN 时将申请管理员权限。" if action == "uninstall" else
                  "服务将在后台待命。退出 Anti.Wall 时会释放虚拟网卡。")
        if action == "repair":
            detail = "修复后，仅当前 Windows 用户获准使用此服务。\n" + detail
        if messagebox.askyesno(label, f"{question}\n\n{detail}\n本次操作需要 Windows 管理员授权。",
                               parent=self.winfo_toplevel(), default=messagebox.NO):
            self._start(f"正在{label}，请确认 Windows 授权…", service.manage, action)

    def _saved_mode(self):
        if self._status is None:
            return ""
        return "service" if self._status["enabled"] else "portable"

    def _start(self, message, operation, *args):
        if self.busy:
            return
        self.busy = True
        self._controls()
        self.notice.configure(text=message, foreground="#346391")
        Thread(target=_request, args=(self._results, operation, args), daemon=True).start()
        self._timer = self.after(40, self._poll, bool(args))

    def _poll(self, changed):
        self._timer = None
        try:
            state, error = self._results.get_nowait()
        except Empty:
            self._timer = self.after(40, self._poll, changed)
            return
        self.busy = False
        if state is not None:
            self._status = state
        self.mode.set(self._saved_mode())
        self._controls()
        if error:
            self.notice.configure(text=error, foreground="#a33428")
            return

        version = str(state["version"] or "").lstrip("vV")
        self.version.configure(text="版本  " + ("v" + version if version else "—"))
        color = "#11744d" if state["ready"] else (
            "#915708" if state["installed"] or state["enabled"] else "#596f86")
        self.status.configure(text=state["message"], foreground=color)
        if self.tun_active:
            hint = "请先在主窗口关闭 TUN，再切换模式或管理服务。"
        elif state["enabled"] and not state["ready"]:
            hint = "服务不可用。请恢复服务或选择便携模式。"
        elif state["enabled"]:
            hint = "日常开关 TUN 无需重复授权。退出程序会释放虚拟网卡，服务仍在待命。"
        else:
            hint = "便携模式每次开启 TUN 都需要授权。使用服务模式可免重复授权。"
        self.notice.configure(text=hint, foreground="#346391")
        if changed:
            self.on_change()

    def destroy(self):
        if self._timer is not None:
            self.after_cancel(self._timer)
            self._timer = None
        super().destroy()
        # Widget/master cycles can otherwise release Tcl variables on a
        # background thread on a later visit to Settings.
        self.mode = None
        self.on_change = None
        self.modes.clear()
        self.buttons.clear()
