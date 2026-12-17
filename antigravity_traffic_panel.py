"""Compact traffic readout. All I/O and accounting stay in the worker."""

from datetime import datetime
import tkinter as tk
from tkinter import font, messagebox, ttk

from antigravity_brand import ICON_PATH


BLUE = "#1765c1"
ORANGE = "#bf630a"
RED = "#bf3834"
MUTED = "#466788"


def _size(value):
    if value is None:
        return "—"
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if value < 1024 or unit == "PB":
            return f"{value:.0f} B" if unit == "B" else f"{value:.2f} {unit}"
        value /= 1024


def _stamp(value, pattern="%Y-%m-%d %H:%M"):
    if value:
        try:
            return datetime.fromtimestamp(value).strftime(pattern)
        except (ValueError, OSError, OverflowError):
            pass
    return "—"


class _UsageDetails(tk.Toplevel):
    def __init__(self, owner):
        super().__init__(owner)
        self.withdraw()
        self.title("订阅流量")
        if self.tk.call("tk", "windowingsystem") == "win32":
            self.iconbitmap(str(ICON_PATH))
        root = owner.winfo_toplevel()
        self.transient(root)
        self.bind("<Escape>", lambda _event: self.destroy())

        body = ttk.Frame(self, padding=(16, 12))
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=1)
        body.rowconfigure(1, weight=1)
        header = ttk.Frame(body)
        header.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 10))
        self.today = ttk.Label(header, style="Section.TLabel", foreground=BLUE)
        self.today.pack(side="right", padx=(12, 0))
        self.name = ttk.Label(header, style="Section.TLabel", width=1)
        self.name.pack(fill="x", expand=True)

        self.apps = ttk.Treeview(body, columns=("app", "used"), show="headings", height=5,
                                 selectmode="none")
        self.apps.heading("app", text="应用 / 入口", anchor="w")
        self.apps.heading("used", text="今日上传 + 下载", anchor="e")
        self.apps.column("app", width=300, anchor="w")
        self.apps.column("used", width=170, anchor="e", stretch=False)
        self.apps.grid(row=1, column=0, sticky="nsew")
        self.scroll = ttk.Scrollbar(body, command=self.apps.yview)
        self.apps.configure(yscrollcommand=self._scroll)
        self.quota = ttk.Label(body, justify="left")
        self.quota.grid(row=2, column=0, columnspan=2, sticky="w", pady=(10, 4))
        self.note = ttk.Label(body, style="Muted.TLabel", justify="left")
        self.note.grid(row=3, column=0, columnspan=2, sticky="w")
        ttk.Button(body, text="关闭", command=self.destroy, style="Primary.TButton").grid(
            row=4, column=0, columnspan=2, sticky="e", pady=(10, 0))
        self.render(owner.data, owner.badge["text"])
        self.update_idletasks()
        width = min(self.winfo_reqwidth() + self.scroll.winfo_reqwidth(), self.winfo_screenwidth() - 32)
        height = min(self.winfo_reqheight(), self.winfo_screenheight() - 85)
        x = root.winfo_rootx() + (root.winfo_width() - width) // 2
        y = root.winfo_rooty() + (root.winfo_height() - height) // 2
        self.geometry(f"{width}x{height}+{x}+{max(32, y)}")
        self.minsize(width, min(300, height))
        self.deiconify()
        self.grab_set()

    def _scroll(self, first, last):
        self.scroll.set(first, last)
        if float(first) > 0 or float(last) < 1:
            self.scroll.grid(row=1, column=1, sticky="ns")
        else:
            self.scroll.grid_remove()

    def render(self, row, status):
        self.name.configure(text=row["name"])
        self.today.configure(text=f"今日已用  {_size(row.get('today', 0))}")
        ordered = sorted(row.get("by_app", {}).items(), key=lambda item: (-item[1], item[0]))
        items = [(name, _size(value)) for name, value in ordered if value]
        if not items:
            items = [("今天还没有记录到代理流量。", "—")]
        # Update rows in place so that live samples don't jump back to the top.
        existing = self.apps.get_children()
        for index, values in enumerate(items):
            if index < len(existing):
                self.apps.item(existing[index], values=values)
            else:
                self.apps.insert("", "end", values=values)
        if len(existing) > len(items):
            self.apps.delete(*existing[len(items):])

        if row["stale"]:
            status = "最近一次同步失败"
        used, total = row["used"], row["total"]
        remaining = max(0, total - used) if total and used is not None else None
        self.quota.configure(text=(
            f"套餐已用  {_size(used)} / {_size(total)}    剩余  {_size(remaining)}    {status}\n"
            f"上次同步  {_stamp(row['updated'])}    套餐到期  {_stamp(row['expire'])}"))
        if used is None:
            billing = ("请检查网络或更新订阅后重试。" if row["stale"] else
                       "订阅来源未提供完整的用量和套餐总量。")
        else:
            billing = ("套餐已用量含本机估算，" if row["estimated"] else "") + "实际扣量以订阅商数据为准。"
        self.note.configure(text=(
            "仅统计本机经 Anti.Wall 记录的代理流量，每天零点重新累计。\n"
            "系统代理与 TUN 按连接采样估算，部分短连接可能未计入。\n" + billing))


class _UsageRow(ttk.Frame):
    def __init__(self, owner):
        super().__init__(owner.body, height=owner.row_height, cursor="hand2")
        self.grid_propagate(False)
        self.rowconfigure(0, weight=1)
        for col, weight in enumerate((13, 9, 16, 15, 23, 15, 9)):
            self.columnconfigure(col, weight=weight, uniform="usage")
        self.name, self.badge, self.today, self.amount, self.remaining, self.percent = (
            ttk.Label(self, width=1, anchor="w" if i < 2 else "e", font=owner.text_font)
            for i in (0, 1, 3, 4, 5, 6)
        )
        self.today.configure(foreground=BLUE, cursor="hand2", takefocus=1)
        for key in ("<Return>", "<space>"):
            self.today.bind(key, self._details)
        self.bar = tk.Canvas(self, width=1, height=12, bg="white", bd=0, highlightthickness=0)
        self.track = self.bar.create_line(0, 6, 0, 6, width=8, capstyle="round", fill="#e0eefc")
        self.fill = self.bar.create_line(0, 6, 0, 6, width=8, capstyle="round")
        self.ratio = 0
        self.bar.bind("<Configure>", self._draw)
        self.data = self.details = None
        for col, child in enumerate((self.name, self.badge, self.bar, self.today,
                                     self.amount, self.remaining, self.percent)):
            child.grid(row=0, column=col, sticky="ew", padx=(0, 5) if col < 3 else (4, 0))
        for widget in (self, *self.winfo_children()):
            widget.bind("<MouseWheel>", owner.wheel)
            widget.bind("<Button-1>", self._details)

    def _draw(self, event=None):
        span = max(1, self.bar.winfo_width() - 9)
        self.bar.coords(self.track, 4, 6, 4 + span, 6)
        self.bar.coords(self.fill, 4, 6, 4 + max(1, round(self.ratio * span)), 6)

    def render(self, row, now):
        expired = bool(row["expire"] and row["expire"] <= now)
        if self.data == row and self.expired == expired:
            return
        self.data, self.expired = dict(row), expired
        used, total = row["used"], row["total"]
        known = used is not None and bool(total)
        ratio = used / total if known else 0
        self.ratio = min(1, max(0, ratio))
        color = RED if ratio >= 0.95 else ORANGE if ratio >= 0.8 else BLUE
        self.name.configure(text=row["name"])
        if expired:
            status, tint = "已到期", RED
        elif row["stale"]:
            status, tint = ("缓存" if known else "同步失败"), ORANGE
        elif not known:
            status, tint = "暂无数据", MUTED
        else:
            status, tint = ("估算" if row["estimated"] else "已同步"), MUTED
        self.badge.configure(text=status, foreground=tint)
        self.bar.itemconfigure(self.fill, fill=color, state="normal" if self.ratio else "hidden")
        self._draw()
        self.today.configure(text=f"今日 {_size(row.get('today', 0))}")
        self.amount.configure(text=f"{_size(used)} / {_size(total)}" if known else "—")
        self.remaining.configure(text=f"剩余 {_size(max(0, total - used))}" if known else "—", foreground=MUTED)
        self.percent.configure(text=f"{ratio:.2%}" if known else "—", foreground=color if known else MUTED)
        if self.details and self.details.winfo_exists():
            self.details.render(row, status)

    def _details(self, event):
        if self.details and self.details.winfo_exists():
            self.details.lift()
        else:
            self.details = _UsageDetails(self)


class TrafficPanel(ttk.Frame):
    def __init__(self, parent, on_refresh):
        super().__init__(parent, padding=(12, 4), style="Panel.TFrame")
        self.columnconfigure(0, weight=1)
        self.max_rows = 3
        self.expanded = True
        self.rows = {}
        self.order = None  # Reserve three rows for the picker's initial size measurement.
        points = 8 if self.winfo_fpixels("1i") > 110 else 9
        self.text_font = ("Microsoft YaHei UI", points)
        self.row_height = font.Font(root=self, font=self.text_font).metrics("linespace") + 7
        ttk.Style(self).configure("Traffic.TButton", padding=(5, 2), font=self.text_font)
        head = ttk.Frame(self)
        head.grid(row=0, column=0, sticky="ew")
        for col, weight in enumerate((19, 17, 17, 20, 27)):
            head.columnconfigure(col, weight=weight, uniform="traffic")
        self.title = ttk.Label(head, width=1, text="流量统计", font=("Microsoft YaHei UI", points + 1, "bold"))
        self.up = ttk.Label(head, width=1, font=self.text_font, foreground=BLUE)
        self.down = ttk.Label(head, width=1, font=self.text_font, foreground=BLUE)
        self.by_app = {}
        self.today = ttk.Label(head, width=1, font=self.text_font, foreground=BLUE,
                               cursor="hand2", takefocus=1)
        for key in ("<Button-1>", "<Return>", "<space>"):
            self.today.bind(key, self._show_today)
        self.sync = ttk.Label(head, width=1, font=self.text_font, foreground=MUTED, anchor="e")
        for col, widget in enumerate((self.title, self.up, self.down, self.today, self.sync)):
            widget.grid(row=0, column=col, sticky="ew")
        self.refresh = ttk.Button(head, text="同步额度", width=9, command=on_refresh, style="Traffic.TButton",
                                  state="disabled")
        self.refresh.grid(row=0, column=5, padx=(10, 5))
        self.fold = ttk.Button(head, text="收起", width=6, command=self.toggle, style="Traffic.TButton")
        self.fold.grid(row=0, column=6)
        self.canvas = tk.Canvas(self, width=1, bg="white", bd=0, highlightthickness=0,
                                yscrollincrement=self.row_height)
        self.canvas.grid(row=1, column=0, sticky="ew")
        # A normal Windows scrollbar requests more height than a one-row panel.
        self.rail = ttk.Frame(self, width=16)
        self.scroll = ttk.Scrollbar(self.rail, command=self.canvas.yview)
        self.scroll.place(relwidth=1, relheight=1)
        self.canvas.configure(yscrollcommand=self.scroll.set)
        self.body = ttk.Frame(self.canvas)
        self.body.columnconfigure(0, weight=1)
        window = self.canvas.create_window(0, 0, window=self.body, anchor="nw")
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(window, width=e.width))
        self.canvas.bind("<MouseWheel>", self.wheel)
        self._layout()

    def _show_today(self, event):
        ordered = sorted(self.by_app.items(), key=lambda item: item[1], reverse=True)
        text = "\n".join(f"{name}    {_size(value)}" for name, value in ordered if value)
        text = (text or "今天还没有记录到流量。") + (
            "\n\n仅统计本机 Anti.Wall 代理流量，每天零点重新累计。"
            "\n系统代理与 TUN 按连接采样估算，部分短连接可能未计入。")
        messagebox.showinfo("今日流量 · 按入口统计", text, parent=self)

    def wheel(self, event):
        if event.delta and len(self.rows) > self.max_rows:
            self.canvas.yview_scroll(-1 if event.delta > 0 else 1, "units")
        return "break"

    def toggle(self):
        self.expanded = not self.expanded
        self.fold.configure(text="收起" if self.expanded else "展开")
        self._layout()

    def set_max_rows(self, n):
        self.max_rows = min(3, max(1, n))
        self._layout()

    def _layout(self):
        count = self.max_rows if self.order is None else len(self.order)
        if self.expanded and count:
            self.canvas.configure(height=self.row_height * min(count, self.max_rows),
                                  scrollregion=(0, 0, 0, self.row_height * count))
            self.canvas.grid()
        else:
            self.canvas.grid_remove()
        if self.expanded and count > self.max_rows:
            self.rail.grid(row=1, column=1, sticky="ns", padx=(6, 0))
        else:
            self.rail.grid_remove()

    def render(self, data):
        rows = data["rows"]
        self.title.configure(text=f"流量统计（{len(rows)}）")
        self.up.configure(text=f"↑  {_size(data['up'])}/s")
        self.down.configure(text=f"↓  {_size(data['down'])}/s")
        self.by_app = data.get("by_app", {})
        self.today.configure(text=f"今日  {_size(data['today'])}  ›")
        if data["syncing"]:
            status = "正在同步…"
        elif not rows:
            status = "暂无订阅"
        elif data["last_sync"]:
            status = "上次同步 " + _stamp(data["last_sync"], "%m-%d %H:%M")
        else:
            status = "未同步"
        self.sync.configure(text=status)
        self.refresh.configure(state="disabled" if data["syncing"] or not rows else "normal")
        order = tuple(row["id"] for row in rows)
        if self.order != order:
            self.order = order
            for key in self.rows.keys() - set(order):
                self.rows.pop(key).destroy()
            for index, key in enumerate(order):
                if key not in self.rows:
                    self.rows[key] = _UsageRow(self)
                self.rows[key].grid(row=index, column=0, sticky="ew")
            self._layout()
        now = datetime.now().timestamp()
        for row in rows:
            self.rows[row["id"]].render(row, now)
