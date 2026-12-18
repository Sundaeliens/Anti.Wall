"""Local domain history and user-confirmed routing shortcuts."""
from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta
import sqlite3
import tkinter as tk
from tkinter import messagebox, ttk

from antigravity_brand import ICON_PATH
from antigravity_domains import KEEP_DAYS, SHARED, TCP, TUN_TCP, candidates, read_day
from antigravity_system import matching_rule

_PAGE = 200
_FILTERS = ("全部记录", "公网 TCP", "未配置规则", "DNS 推测", "仅 IP", "专用代理", "系统代理", "TUN")


def _load_rows(path, day):
    rows = read_day(path, day)
    for row in rows:
        names = candidates(row)
        row["names"] = names
        row["evidence"] = ("仅 IP" if not names else "内核域名" if row["host"] == names[0]
                           else "DNS 推测" if len(names) == 1 else f"DNS 候选 ×{len(names)}")
        row["search"] = " ".join((row["app"], row["host"], *names, row["process"], row["route"])).casefold()
    return rows


def _match(row, rules):
    if len(row["names"]) == 1:
        return matching_rule(row["names"][0], rules)


def _visible(row, client, category, term, rule):
    if client and client != row["client"] or term not in row["search"]:
        return False
    if category == "公网 TCP":
        return row["source"] in (TCP, TUN_TCP)
    if category == "未配置规则":
        return len(row["names"]) == 1 and not rule
    if category == "DNS 推测":
        return row["evidence"].startswith("DNS")
    if category == "仅 IP":
        return not row["names"]
    return category == "全部记录" or row["source"] == category


class DomainView(tk.Toplevel):
    def __init__(self, owner, path, apps, system, submit, enabled, error):
        super().__init__(owner)
        self.withdraw()
        self.title("Anti.Wall · 域名监控")
        self.iconbitmap(str(ICON_PATH))
        self.transient(owner)
        self.path, self.system, self.submit, self.enabled = path, system, submit, enabled
        self.clients = list(apps)
        self.names = dict(system="系统节点", direct="直连", reject="阻止")
        self.names.update({key: app["name"] for key, app in apps.items()})
        self.rows = []
        self.visible = {}
        self.page = 0
        self.selected = None
        self.pending = False
        self._timer = self._future = None
        self._reader = ThreadPoolExecutor(max_workers=1, thread_name_prefix="domain-view")
        self._loading_day = None
        self.health = tk.StringVar(self, error)
        self.note = tk.StringVar(self)
        box = ttk.Frame(self, padding=(16, 12))
        box.pack(fill="both", expand=True)
        box.columnconfigure(0, weight=1)
        box.rowconfigure(2, weight=1)
        head = ttk.Frame(box)
        head.grid(row=0, column=0, sticky="ew")
        ttk.Label(head, text="域名监控", style="Heading.TLabel").pack(side="left")
        self.badge = ttk.Label(head, style="Active.TLabel", padding=(8, 4))
        self.badge.pack(side="left", padx=12)
        self.refresh_button = ttk.Button(head, text="刷新", width=6, command=self.refresh)
        self.refresh_button.pack(side="right")
        self.pause = ttk.Button(head, width=9, command=self._toggle)
        self.pause.pack(side="right", padx=6)
        self._set_badge()
        tools = ttk.Frame(box)
        tools.grid(row=1, column=0, sticky="ew", pady=(12, 8))
        tools.columnconfigure(3, weight=1)
        self.date = ttk.Combobox(tools, state="readonly", width=16)
        self._dates(date.today())
        self.app = ttk.Combobox(tools, state="readonly", width=17)
        self.category = ttk.Combobox(tools, state="readonly", width=14, values=_FILTERS)
        self.category.current(0)
        self._app_options()
        for i, combo in enumerate((self.date, self.app, self.category)):
            combo.grid(row=0, column=i, sticky="ew", padx=(0, 7))
            combo.bind("<<ComboboxSelected>>", self._date_changed if i == 0 else self._filter)
        self.query = tk.StringVar(self)
        ttk.Label(tools, text="搜索域名、IP 或进程", style="Muted.TLabel").grid(row=0, column=3, sticky="e", padx=6)
        self.entry = ttk.Entry(tools, textvariable=self.query, width=24)
        self.entry.grid(row=0, column=4, sticky="ew")
        self.query.trace_add("write", self._filter)
        ttk.Button(tools, text="清除", width=5, command=lambda: self.query.set("")).grid(
            row=0, column=5, padx=(6, 0))
        table = ttk.Frame(box)
        table.grid(row=2, column=0, sticky="nsew")
        table.columnconfigure(0, weight=1)
        table.rowconfigure(0, weight=1)
        cols = (("应用 / 入口", 107), ("域名 / IP", 244), ("识别依据", 100), ("连接来源", 106),
                ("实际去向", 149), ("当前规则", 116), ("次数", 60), ("最近时间", 92))
        self.tree = ttk.Treeview(table, columns=[c[0] for c in cols], show="headings",
                                 height=10, selectmode="browse")
        for i, (name, width) in enumerate(cols):
            align = "e" if i >= 6 else "w"
            self.tree.heading(name, text=name, anchor=align)
            self.tree.column(name, width=width, minwidth=width if i != 1 else 180, stretch=i == 1, anchor=align)
        self.tree.tag_configure("check", foreground="#a65709")
        self.tree.tag_configure("unknown", foreground="#586f87")
        self.tree.grid(row=0, column=0, sticky="nsew")
        ys = ttk.Scrollbar(table, command=self.tree.yview)
        xs = ttk.Scrollbar(table, command=self.tree.xview, orient="horizontal")
        ys.grid(row=0, column=1, sticky="ns")
        xs.grid(row=1, column=0, sticky="ew")
        self.tree.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        self.tree.bind("<<TreeviewSelect>>", self._select)
        self.tree.bind("<Control-c>", self._copy)
        pager = ttk.Frame(box)
        pager.grid(row=3, column=0, sticky="ew", pady=6)
        self.summary = ttk.Label(pager, text="读取本地记录…", style="Muted.TLabel")
        self.summary.pack(side="left")
        self.next = ttk.Button(pager, text="下一页", width=6, command=lambda: self._page(1))
        self.next.pack(side="right")
        self.prev = ttk.Button(pager, text="上一页", width=6, command=lambda: self._page(-1))
        self.prev.pack(side="right", padx=5)
        detail = ttk.Frame(box, style="Panel.TFrame", padding=(10, 7))
        detail.grid(row=4, column=0, sticky="ew")
        detail.columnconfigure(1, weight=1)
        self.info = ttk.Label(detail, width=1)
        self.info.grid(row=0, column=0, columnspan=6, sticky="ew", pady=(0, 4))
        self.route = ttk.Label(detail, style="Muted.TLabel", width=1)
        self.route.grid(row=1, column=0, columnspan=6, sticky="ew", pady=(0, 8))
        self.route.bind("<Configure>", lambda e: self.route.configure(wraplength=max(200, e.width - 6)))
        ttk.Label(detail, text="目标").grid(row=2, column=0, padx=(0, 6))
        self.host = ttk.Combobox(detail, state="readonly", width=20)
        self.host.grid(row=2, column=1, sticky="ew")
        self.host.bind("<<ComboboxSelected>>", self._buttons)
        self.copy = ttk.Button(detail, text="复制", width=5, command=self._copy)
        self.copy.grid(row=2, column=2, padx=6)
        ttk.Label(detail, text="跟随应用").grid(row=2, column=3, padx=(12, 6))
        self.target = ttk.Combobox(detail, state="readonly", width=14,
                                   values=[self.names[key] for key in self.clients])
        self.target.grid(row=2, column=4)
        self.target.bind("<<ComboboxSelected>>", self._buttons)
        self.add = ttk.Button(detail, text="添加精确规则", style="Primary.TButton", command=self._add)
        self.add.grid(row=2, column=5, padx=(6, 0))
        self.hint = ttk.Label(detail, textvariable=self.note, style="Muted.TLabel", width=1)
        self.hint.grid(row=3, column=0, columnspan=6, sticky="ew", pady=(5, 0))
        footer = ttk.Frame(box)
        footer.grid(row=5, column=0, sticky="ew", pady=(9, 0))
        footer.columnconfigure(0, weight=1)
        ttk.Label(footer, text="本机保留近 30 天。公网 TCP 可能经 TUN 转发，DNS 候选来自系统共享缓存。",
                  style="Muted.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(footer, textvariable=self.health, foreground="#a65709", width=1).grid(
            row=1, column=0, sticky="ew")
        self.clear = ttk.Button(footer, text="清空记录", width=8, command=self._clear)
        self.clear.grid(row=0, column=1, rowspan=2, padx=7)
        ttk.Button(footer, text="关闭", width=6, command=self.destroy).grid(row=0, column=2, rowspan=2)
        self._select()
        self.bind("<Escape>", lambda _: self.destroy())
        self.update_idletasks()
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        w, h = min(sw-36, max(1060, self.winfo_reqwidth())), min(sh-90, max(610, self.winfo_reqheight()))
        self.minsize(min(w, 900), min(h, 495))
        x = max(0, min(sw-w, owner.winfo_rootx() + (owner.winfo_width()-w)//2))
        y = max(25, min(sh-h-55, owner.winfo_rooty() + (owner.winfo_height()-h)//2))
        self.geometry(f"{w}x{h}+{x}+{y}")
        self.deiconify()
        self.grab_set()
        self.refresh()

    def _set_badge(self):
        self.badge.configure(text="●  后台记录中" if self.enabled else "○  记录已暂停")
        self.pause.configure(text="暂停记录" if self.enabled else "恢复记录")

    def _dates(self, today):
        previous = self.dates[self.date.current()] if self.date.current() > 0 else None
        self.dates = [(today - timedelta(days=i)).isoformat() for i in range(KEEP_DAYS)]
        self.date.configure(values=[
            ("今天  " if i == 0 else "昨天  " if i == 1 else "") + day for i, day in enumerate(self.dates)])
        self.date.current(self.dates.index(previous) if previous in self.dates else 0)

    def _app_options(self):
        keys = [None, *self.clients, *SHARED]
        names = {**self.names, **SHARED}
        for row in self.rows:
            if row["client"] not in names:
                keys.append(row["client"])
                names[row["client"]] = row["app"] + "（已移除）"
        last = self.app_keys[self.app.current()] if hasattr(self, "app_keys") and self.app.current() >= 0 else None
        self.app_keys = keys
        self.app.configure(values=["全部应用", *(names[key] for key in keys[1:])])
        self.app.current(keys.index(last) if last in keys else 0)

    def _date_changed(self, *_):
        self.rows = []
        self._filter()
        self.refresh()

    def refresh(self):
        if self._timer:
            self.after_cancel(self._timer)
        today = date.today()
        if self.dates[0] != today.isoformat():
            self._dates(today)
            self.rows = []
            self._filter()
        if not self._future:
            self._loading_day = self.dates[self.date.current()]
            self._future = self._reader.submit(_load_rows, self.path, self._loading_day)
        self._timer = self.after(60, self._loaded)

    def _loaded(self):
        self._timer = None
        if not self._future.done():
            self._timer = self.after(80, self._loaded)
            return
        future, self._future = self._future, None
        if self._loading_day != self.dates[self.date.current()]:
            self.refresh()
            return
        try:
            rows = future.result()
        except (OSError, sqlite3.Error):
            self.summary.configure(text="读取记录失败，请检查配置目录权限。")
        else:
            if rows != self.rows or not rows:
                self.rows = rows
                self._app_options()
                self._render()
        self._timer = self.after(4000, self.refresh)

    def _filter(self, *_):
        self.page = 0
        self._render()

    def _page(self, delta):
        self.page = max(0, self.page + delta)
        self._render()

    def _render(self):
        selected = self.tree.selection()
        position = (self.tree.yview() or (0,))[0]
        self.tree.delete(*self.tree.get_children())
        rules = self.system["rules"]
        term = self.query.get().strip().casefold()
        client, category = self.app_keys[self.app.current()], self.category.get()
        matches = []
        count = 0
        for row in self.rows:
            rule = _match(row, rules)
            if _visible(row, client, category, term, rule):
                matches.append((row, rule))
                count += row["hits"]
        pages = max(1, (len(matches)+_PAGE-1)//_PAGE)
        self.page = min(self.page, pages-1)
        self.prev.configure(state="normal" if self.page else "disabled")
        self.next.configure(state="normal" if self.page+1 < pages else "disabled")
        self.summary.configure(text=(f"共 {len(matches)} 条记录  ·  观测 {count} 次  ·  第 {self.page+1} / {pages} 页"
                                     if matches else "暂无符合条件的记录。新连接会在采样后显示。"))
        self.visible = {}
        for row, rule in matches[self.page*_PAGE:(self.page+1)*_PAGE]:
            key = str(row["id"])
            self.visible[key] = row
            names = row["names"]
            label = names[0] if len(names) == 1 else row["host"]
            state = "未配置" if len(names) == 1 else "待核实"
            if rule:
                state = self.names.get(rule["target"], rule["target"]) if rule["enabled"] else "已停用"
                if row["evidence"] != "内核域名":
                    state = "推测 · " + state
            target = row["route"].split(" → ")[-1] or "出口待核"
            tag = "check" if not row["route"] else "unknown" if not names else ""
            self.tree.insert("", "end", iid=key, values=(row["app"], label, row["evidence"], row["source"],
                             target, state, row["hits"], row["last"][11:]), tags=(tag,))
        if selected and selected[0] in self.visible:
            self.tree.selection_set(selected[0])
            self.tree.yview_moveto(position)
        else:
            self.tree.yview_moveto(0)
        self._select()

    def _select(self, *_):
        selection = self.tree.selection()
        row = self.visible.get(selection[0]) if selection else None
        if row is not None and self.selected == row:
            return
        previous = self.selected
        same_target = row and previous and row["id"] == previous["id"]
        self.selected = row
        if not row:
            self.info.configure(text="选择一条记录，查看首次和最近时间、目标地址及完整代理链。")
            self.route.configure(text="匹配规则按当前域名规则表计算。专用端口始终使用应用所选节点。")
            self.host.configure(values=())
            self.host.set("")
            self.target.set("")
        else:
            process = f"    {row['process']}  PID {row['pid']}" if row["process"] else ""
            self.info.configure(text=f"首次 {row['first']}    最近 {row['last']}    目标 {row['host']}  端口 {row['port']}{process}")
            self.route.configure(text="代理链  " + row["route"] if row["route"] else
                                 "观察到进程连接公网 IP，无法仅凭该记录确定实际出口。")
            self.host.configure(values=row["names"] or (row["host"],))
            if not same_target or previous["names"] != row["names"]:
                self.host.set("请选择并核实 DNS 候选" if len(row["names"]) > 1 else (row["names"] or (row["host"],))[0])
            if not same_target:
                if row["client"] in self.clients:
                    self.target.current(self.clients.index(row["client"]))
                else:
                    self.target.set("")
        self._buttons()

    def _buttons(self, *_):
        row = self.selected
        host = self.host.get()
        valid = bool(row and host in row["names"])
        rule = matching_rule(host, self.system["rules"]) if valid else None
        self.copy.configure(state="normal" if row and (valid or host == row["host"]) else "disabled")
        ready = valid and not rule and self.target.current() >= 0 and not self.system.get("error")
        self.add.configure(state="normal" if ready and not self.pending else "disabled")
        if self.system.get("error"):
            hint = "规则配置异常，请检查「规则管理」。"
        elif not row:
            hint = "仅记录连接元数据，不记录网址路径、请求内容或密钥。"
        elif not valid:
            hint = "一个 IP 可能对应多个网站，请先核实候选域名。" if row["names"] else "暂无域名，只保留 IP，不能添加域名规则。"
        elif rule:
            kind = "后缀" if rule["kind"] == "suffix" else "精确"
            hint = f"已存在{kind}规则 {rule['domain']}，请在「规则管理」中修改。"
        elif self.target.current() < 0:
            hint = "无法确认来源应用，请手动选择规则要跟随的应用。"
        else:
            hint = "DNS 仅供参考，请核实后再添加规则。" if row["evidence"] != "内核域名" else "确认后保存为精确域名规则，不包含子域名。"
        if not self.pending:
            self.note.set(hint)

    def _copy(self, *_):
        if self.selected and self.host.get() in (*self.selected["names"], self.selected["host"]):
            self.clipboard_clear()
            self.clipboard_append(self.host.get())
            self.note.set("已复制目标。")
        return "break"

    def _send(self, command, data, text):
        self.pending = True
        self.pause.configure(state="disabled")
        self.clear.configure(state="disabled")
        self._buttons()
        self.note.set(text)
        self.submit(command, data, text)

    def _add(self):
        if self.pending or self.add.instate(["disabled"]):
            return
        host, client = self.host.get(), self.clients[self.target.current()]
        guess = "此域名由系统 DNS 缓存推测，可能属于其他程序。请核对。\n\n" if self.selected["evidence"] != "内核域名" else ""
        if messagebox.askyesno("添加精确域名规则", f"{guess}将 {host} 保存为跟随「{self.names[client]}」的精确规则？\n\n"
                               "同一域名经系统代理或 TUN 访问时，其他应用也可能匹配该规则。",
                               parent=self, default=messagebox.NO):
            self._send("domain_rule", (host, client), "正在保存域名规则…")

    def _toggle(self):
        self._send("domain_enable", not self.enabled, "正在更新记录设置…")

    def _clear(self):
        if messagebox.askyesno("清空域名记录", "清空本机所有日期的域名监控记录？普通连接日志和分流规则会保留。",
                               parent=self, default=messagebox.NO):
            self._send("domain_clear", None, "正在清空域名记录…")

    def finish(self, system, enabled, message):
        self.system, self.enabled = system, enabled
        self.pending = False
        self._set_badge()
        self.pause.configure(state="normal")
        self.clear.configure(state="normal")
        self._render()
        self._buttons()
        self.note.set(message)
        self.refresh()

    def destroy(self):
        if self._timer:
            self.after_cancel(self._timer)
        self._reader.shutdown(wait=False, cancel_futures=True)
        super().destroy()
