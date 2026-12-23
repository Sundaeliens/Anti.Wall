"""Manage the profiles used by the private Antigravity proxy."""

import tkinter as tk
from datetime import datetime
from tkinter import messagebox, ttk
from uuid import uuid4
from antigravity_brand import ICON_PATH
from antigravity_subscription_update import DEFAULT_SCHEDULE, validate_schedule
from antigravity_system_panel import _Switch


def _schedule_text(schedule):
    if not schedule["enabled"]:
        return "自动更新已关闭"
    return ("启动时 · " if schedule["startup"] else "") + f"每天 {schedule['time']}"


def _last_success(row):
    if not row:
        return ""
    try:
        stamp = datetime.fromtimestamp(row.get("updated_at")).strftime("%Y-%m-%d %H:%M")
    except (TypeError, ValueError, OverflowError, OSError):
        stamp = "未记录"
    return "上次成功  " + stamp


class ScheduleDialog(tk.Toplevel):
    def __init__(self, owner):
        super().__init__(owner)
        self.withdraw()
        self.iconbitmap(str(ICON_PATH))
        self.title("订阅自动更新")
        self.transient(owner)
        self.resizable(False, False)
        current = owner.schedule
        self.enabled = current["enabled"]
        self.startup = tk.BooleanVar(self, value=current["startup"])
        self.time = tk.StringVar(self, value=current["time"])
        self.error = tk.StringVar(self)

        form = ttk.Frame(self, padding=(20, 14, 20, 16))
        form.pack(fill="both", expand=True)
        header = ttk.Frame(form)
        header.grid(row=0, column=0, columnspan=3, sticky="ew")
        ttk.Label(header, text="自动更新订阅", style="Heading.TLabel").pack(side="left")
        self.switch = _Switch(header, self._toggle)
        self.switch.pack(side="right")
        self.state_label = ttk.Label(header, style="Muted.TLabel")
        self.state_label.pack(side="right", padx=(12, 4))
        ttk.Separator(form).grid(row=1, column=0, columnspan=3, sticky="ew", pady=(10, 12))
        ttk.Label(form, text="每天").grid(row=2, column=0, sticky="w")
        self.daily = ttk.Entry(form, width=7, textvariable=self.time)
        self.daily.grid(row=2, column=1, sticky="ew", padx=8, pady=4)
        ttk.Label(form, text="本机时间（24 小时制）").grid(row=2, column=2, sticky="w")
        self.startup_check = ttk.Checkbutton(form, text=" 启动 Anti.Wall 时也更新", variable=self.startup)
        self.startup_check.grid(row=3, column=0, columnspan=3, sticky="w", pady=(8, 4))
        ttk.Label(form, text="定时更新仅在 Anti.Wall 运行时执行。\n本机网络下载失败后，将自动用已有节点重试。",
                  style="Muted.TLabel").grid(row=4, column=0, columnspan=3, sticky="w", pady=(8, 0))
        ttk.Label(form, textvariable=self.error, foreground="#b02818").grid(
            row=5, column=0, columnspan=3, sticky="w", pady=6)
        actions = ttk.Frame(form)
        actions.grid(row=6, column=0, columnspan=3, sticky="e")
        ttk.Button(actions, text="取消", command=self._close).pack(side="left", padx=(0, 8))
        ttk.Button(actions, text="保存设置", command=self._save, style="Primary.TButton").pack(side="left")
        self._controls()
        self.protocol("WM_DELETE_WINDOW", self._close)
        self.bind("<Escape>", lambda event: self._close())
        self.update_idletasks()
        x = owner.winfo_rootx() + (owner.winfo_width() - self.winfo_reqwidth()) // 2
        y = owner.winfo_rooty() + (owner.winfo_height() - self.winfo_reqheight()) // 2
        self.geometry(f"+{x}+{max(32, y)}")
        self.deiconify()
        self.grab_set()

    def _toggle(self):
        self.enabled = not self.enabled
        self._controls()

    def _controls(self):
        self.switch.render(self.enabled, True)
        self.state_label.configure(text="已开启" if self.enabled else "已关闭")
        state = "normal" if self.enabled else "disabled"
        self.daily.configure(state=state)
        self.startup_check.configure(state=state)
        self.error.set("")

    def _close(self):
        self.destroy()
        self.master.grab_set()

    def _save(self):
        settings = dict(self.master.schedule, enabled=self.enabled)
        if self.enabled:
            settings.update(time=self.time.get().strip(), startup=self.startup.get())
        try:
            settings = validate_schedule(settings)
            self.master.on_schedule(settings)
        except ValueError as exc:
            self.error.set(str(exc))
            return
        except OSError:
            self.error.set("保存失败，请检查配置文件夹的写入权限。")
            return
        self.master.schedule = settings
        self.master.schedule_label.configure(text=_schedule_text(settings))
        self.master.notice.set("自动更新设置已保存。")
        self._close()


class SubscriptionDialog(tk.Toplevel):
    def __init__(self, owner, entries, imports, on_submit, *, catalog=None, schedule=None, on_schedule=None):
        super().__init__(owner)
        self.iconbitmap(str(ICON_PATH))
        self.title("管理订阅")
        self.transient(owner)
        self.configure(background="#FFFFFF")
        self.entries = [dict(item) for item in entries]
        self.imports = dict(imports)
        self.catalog = {}
        self.download_groups = []
        self.on_submit = on_submit
        self.schedule = dict(schedule or DEFAULT_SCHEDULE)
        self.on_schedule = on_schedule
        self.edit_id = None
        self.missing_file = ""
        self.pending = False
        self.after_save = None
        self.kind = tk.StringVar(self, value="url")
        self.name = tk.StringVar(self)
        self.address = tk.StringVar(self)
        self.import_choice = tk.StringVar(self)
        self.notice = tk.StringVar(self)
        self.heading = tk.StringVar(self)
        self.reveal = tk.BooleanVar(self, value=False)

        names = list(self.imports.values())
        self.import_labels = {
            file: label if names.count(label) == 1 else f"{label}  ·  {file}"
            for file, label in self.imports.items()
        }
        self.import_files = {label: file for file, label in self.import_labels.items()}

        main = ttk.Frame(self, padding=(20, 14, 20, 16))
        main.pack(fill="both", expand=True)
        main.columnconfigure(2, weight=1)
        main.rowconfigure(2, weight=1)
        header = ttk.Frame(main)
        header.grid(row=0, column=0, columnspan=3, sticky="ew")
        ttk.Label(header, text="管理订阅", style="Heading.TLabel").pack(side="left")
        self.schedule_button = ttk.Button(header, text="自动更新…", command=lambda: ScheduleDialog(self))
        self.schedule_label = ttk.Label(header, text=_schedule_text(self.schedule), style="Muted.TLabel")
        if on_schedule is not None:
            self.schedule_button.pack(side="right")
            self.schedule_label.pack(side="right", padx=10)
        ttk.Separator(main).grid(row=1, column=0, columnspan=3, sticky="ew", pady=(10, 12))
        left = ttk.Frame(main)
        left.grid(row=2, column=0, sticky="nsew")
        left.rowconfigure(1, weight=1)
        self.list_heading = ttk.Label(left, style="Section.TLabel")
        self.list_heading.grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 6))
        self.items = tk.Listbox(left, width=17, height=7, background="#FFFFFF", foreground="#133B65",
                                highlightbackground="#BAD7F5", highlightcolor="#1765C1", highlightthickness=1,
                                selectbackground="#DDEEFF", selectforeground="#123A68", borderwidth=0,
                                activestyle="none", exportselection=False, font=("Microsoft YaHei UI", 10))
        self.items.grid(row=1, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(left, orient="vertical", command=self.items.yview)
        scroll.grid(row=1, column=1, sticky="ns")
        self.items.configure(yscrollcommand=scroll.set)
        self.items.bind("<<ListboxSelect>>", self._select)
        self.add_button = ttk.Button(left, text="＋ 添加订阅", command=self._new)
        self.add_button.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(8, 0))
        self.remove_button = ttk.Button(left, text="删除订阅", command=self._remove)
        self.remove_button.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(6, 0))
        ttk.Separator(main, orient="vertical").grid(row=2, column=1, sticky="ns", padx=16)

        form = ttk.Frame(main)
        form.grid(row=2, column=2, sticky="nsew")
        form.columnconfigure(0, weight=1)
        section = ttk.Frame(form)
        section.grid(row=0, column=0, sticky="ew", pady=(0, 6))
        self.title_label = ttk.Label(section, textvariable=self.heading, style="Section.TLabel")
        self.title_label.pack(side="left")
        self.last_update = ttk.Label(section, style="Muted.TLabel")
        self.last_update.pack(side="right", padx=(8, 0))
        sources = ttk.Frame(form)
        sources.grid(row=1, column=0, sticky="w")
        self.radios = []
        for text, value in (("订阅链接", "url"), ("从 Clash 导入", "clash")):
            radio = ttk.Radiobutton(sources, text=text, variable=self.kind, value=value, command=self._source_changed)
            radio.pack(side="left", padx=(0, 12))
            self.radios.append(radio)
        ttk.Label(form, text="显示名称").grid(row=2, column=0, sticky="w", pady=(12, 3))
        self.name_entry = ttk.Entry(form, textvariable=self.name, width=38)
        self.name_entry.grid(row=3, column=0, sticky="ew")
        self.source_label = ttk.Label(form)
        self.source_label.grid(row=4, column=0, sticky="w", pady=(10, 3))
        self.address_entry = ttk.Entry(form, textvariable=self.address, width=38, show="•")
        self.address_entry.grid(row=5, column=0, sticky="ew")
        self.verge_combo = ttk.Combobox(form, textvariable=self.import_choice,
                                        values=list(self.import_files), state="readonly", width=36)
        self.verge_combo.grid(row=5, column=0, sticky="ew")
        self.verge_combo.bind("<<ComboboxSelected>>", self._suggest_name)
        self.show_url = ttk.Checkbutton(form, text="显示链接", variable=self.reveal, command=self._toggle_url)
        self.show_url.grid(row=6, column=0, sticky="w", pady=(5, 0))
        self.download_form = ttk.Frame(form)
        self.download_form.grid(row=7, column=0, sticky="ew", pady=(8, 0))
        self.download_form.columnconfigure(1, weight=1)
        ttk.Label(self.download_form, text="下载方式").grid(row=0, column=0, sticky="w", padx=(0, 8))
        self.download_mode = ttk.Combobox(self.download_form, state="readonly", width=24)
        self.download_mode.grid(row=0, column=1, sticky="ew")
        self.download_mode.bind("<<ComboboxSelected>>", lambda event: self._download_nodes())
        self.download_label = ttk.Label(self.download_form, text="下载节点")
        self.download_label.grid(row=1, column=0, sticky="w", padx=(0, 8), pady=(4, 0))
        self.download_node = ttk.Combobox(self.download_form, state="readonly", width=24)
        self.download_node.grid(row=1, column=1, sticky="ew", pady=(4, 0))
        self._set_catalog(catalog or {})
        self.info = ttk.Label(form, style="Muted.TLabel", wraplength=400)
        self.info.grid(row=8, column=0, sticky="w", pady=(6, 10))
        self.address.trace_add("write", lambda *_: self._risk_hint())
        actions = ttk.Frame(form)
        actions.grid(row=9, column=0, sticky="ew", pady=(5, 0))
        actions.columnconfigure(2, weight=1)
        self.refresh_button = ttk.Button(actions, text="更新订阅", command=self._refresh)
        self.refresh_button.grid(row=0, column=0, sticky="w")
        self.save_button = ttk.Button(actions, text="保存订阅", style="Primary.TButton", command=self._save)
        self.save_button.grid(row=0, column=3, sticky="e", padx=(6, 0))
        ttk.Label(main, textvariable=self.notice, wraplength=570, style="Muted.TLabel").grid(
            row=3, column=0, columnspan=3, sticky="w", pady=(12, 0))
        self.protocol("WM_DELETE_WINDOW", self._close)
        self.bind("<Escape>", lambda event: self._close())
        self._redraw_list()
        self._new()
        self.grab_set()
        self.update_idletasks()
        self.minsize(self.winfo_reqwidth(), self.winfo_reqheight())

    def _close(self):
        if not self.pending:
            self.destroy()

    def _redraw_list(self):
        self.items.delete(0, "end")
        for row in self.entries:
            plain = row["kind"] == "url" and row["source"].lower().startswith("http://")
            self.items.insert("end", row["name"] + ("  · HTTP" if plain else ""))
            if plain:
                self.items.itemconfigure("end", foreground="#98500a")
        self.list_heading.configure(text=f"已添加的订阅（{len(self.entries)}）")

    def _select(self, event=None):
        selection = self.items.curselection()
        if not self.pending and selection:
            row = self.entries[selection[0]]
            if row["id"] != self.edit_id:
                self._fill(row)

    def _new(self):
        self.items.selection_clear(0, "end")
        self._fill(None)

    def _fill(self, row):
        self.edit_id = row["id"] if row else None
        self.last_update.configure(text=_last_success(row))
        self.heading.set("编辑订阅" if row else "添加订阅")
        self.name.set(row["name"] if row else "")
        kind = row["kind"] if row else "url"
        self.kind.set(kind)
        self.address.set(row["source"] if kind == "url" and row else "")
        file = row["source"] if kind == "clash" and row else ""
        self.missing_file = file if file and file not in self.import_labels else ""
        self.import_choice.set(f"原 Clash 文件：{file}" if self.missing_file else self.import_labels.get(file, ""))
        self.reveal.set(False)
        self._toggle_url()
        self.notice.set("")
        self._source_changed()

    def _risk_hint(self):
        if self.kind.get() == "url" and self.address.get().strip().lower().startswith("http://"):
            self.info.configure(text="⚠ HTTP 明文传输，订阅令牌可能泄露。\n建议使用供应商提供的 HTTPS 链接。",
                                foreground="#98500a")
        else:
            self.info.configure(text="支持 Clash / Mihomo 订阅链接。\n本机下载失败会用已有节点重试。", foreground="")

    def _source_changed(self):
        if self.kind.get() == "url":
            self.source_label.configure(text="订阅地址")
            self.verge_combo.grid_remove()
            self.address_entry.grid()
            self.show_url.grid()
            self.download_form.grid()
            self._risk_hint()
        else:
            self.source_label.configure(text="本机 Clash Verge 订阅")
            self.address_entry.grid_remove()
            self.show_url.grid_remove()
            self.download_form.grid_remove()
            self.verge_combo.grid()
            if self.missing_file:
                text = "原文件未在 Clash 中列出。可保留现有副本，也可选择新的来源。"
            else:
                text = ("导入后，节点文件保存在选择器的配置文件夹中。" if self.imports
                        else "本机没有可导入的订阅，可改用订阅链接。")
            self.info.configure(text=text, foreground="")
        self._controls()

    def _controls(self):
        state = "disabled" if self.pending else "normal"
        for widget in (self.add_button, self.save_button, self.items, self.name_entry, self.schedule_button,
                       self.address_entry, self.show_url, *self.radios):
            widget.configure(state=state)
        self.verge_combo.configure(state="disabled" if self.pending else "readonly")
        self.download_mode.configure(state="readonly" if self.download_groups and not self.pending else "disabled")
        self.download_node.configure(state="disabled" if self.pending else "readonly")
        self.remove_button.configure(state=state if self.edit_id else "disabled")
        if self.edit_id:
            self.refresh_button.grid()
            self.refresh_button.configure(state=state)
        else:
            self.refresh_button.grid_remove()

    def _toggle_url(self):
        self.address_entry.configure(show="" if self.reveal.get() else "•")

    def _suggest_name(self, event=None):
        key = self.import_files.get(self.import_choice.get())
        if not self.name.get().strip() and key:
            self.name.set(self.imports[key])

    def _download_group(self):
        index = self.download_mode.current()
        return self.download_groups[index - 1] if index > 0 else None

    def _set_catalog(self, catalog, renames=None):
        old_group = self._download_group()
        old_node = self.download_node.get()
        group = (renames or {}).get(old_group, old_group)
        self.catalog = catalog
        self.download_groups = [name for name, nodes in catalog.items() if nodes]
        labels = ["本机网络", *(f"使用节点 · {name}" for name in self.download_groups)]
        self.download_mode.configure(values=labels)
        self.download_mode.current(1 + self.download_groups.index(group) if group in self.download_groups else 0)
        self._download_nodes(old_node)
        return bool(old_group and (group not in self.download_groups or
                                   (old_node and old_node not in catalog[group])))

    def _download_nodes(self, selected=""):
        group = self._download_group()
        nodes = self.catalog.get(group, ())
        self.download_node.configure(values=nodes)
        self.download_node.set(selected if selected in nodes else "")
        if group is None:
            self.download_label.grid_remove()
            self.download_node.grid_remove()
        else:
            self.download_label.grid()
            self.download_node.grid()

    def _source(self):
        if self.kind.get() == "url":
            return self.address.get().strip()
        label = self.import_choice.get()
        if self.missing_file and label == f"原 Clash 文件：{self.missing_file}":
            return self.missing_file
        return self.import_files.get(label, "")

    def _submit(self, entries, selected, message, refresh_ids=(), *, download=False):
        if download and any(row["id"] == selected and row["kind"] == "url" and
                            row["source"].lower().startswith("http://") for row in entries):
            if not messagebox.askyesno("HTTP 明文订阅", "下载和定时更新可能暴露订阅令牌。即使使用节点也无法替代 HTTPS。"
                                      "\n仍要继续吗？", parent=self, default=messagebox.NO):
                return
        via = None
        group = self._download_group()
        if download and group is not None:
            node = self.download_node.get()
            if node not in self.catalog.get(group, ()):
                self.notice.set("请选择用于下载订阅的节点。")
                self.download_node.focus_set()
                return
            via = group, node
        self.pending = True
        self.after_save = selected
        self._controls()
        self.notice.set(message)
        try:
            self.on_submit(entries, refresh_ids, via)
        except Exception as exc:
            self.failed(str(exc))

    def _save(self):
        if self.pending:
            return
        name = self.name.get().strip()
        if not name:
            self.notice.set("请填写显示名称。")
            self.name_entry.focus_set()
            return
        kind = self.kind.get()
        source = self._source()
        if not source:
            self.notice.set("请填写订阅地址。" if kind == "url" else "请选择要导入的 Clash 订阅。")
            return
        new = {"id": self.edit_id or uuid4().hex, "name": name, "kind": kind, "source": source}
        updated = [new if item["id"] == new["id"] else item for item in self.entries]
        if not self.edit_id:
            updated.append(new)
        previous = next((item for item in self.entries if item["id"] == self.edit_id), {})
        download = kind == "url" and (previous.get("kind"), previous.get("source")) != (kind, source)
        self._submit(updated, new["id"], "正在读取并验证订阅…", download=download)

    def _remove(self):
        if not self.edit_id or self.pending:
            return
        current = next(item for item in self.entries if item["id"] == self.edit_id)
        if messagebox.askyesno("删除订阅", f"从节点选择器删除「{current['name']}」及其节点？",
                               default=messagebox.NO, parent=self):
            self._submit([item for item in self.entries if item["id"] != self.edit_id], None, "正在删除订阅…")

    def _refresh(self):
        if not self.edit_id or self.pending:
            return
        saved = next(item for item in self.entries if item["id"] == self.edit_id)
        source = self._source()
        if (self.name.get().strip(), self.kind.get(), source) != (saved["name"], saved["kind"], saved["source"]):
            self.notice.set("请先保存名称或来源的修改，再更新订阅。")
            return
        self._submit(list(self.entries), self.edit_id, "正在更新已保存的订阅…",
                     (self.edit_id,), download=saved["kind"] == "url")

    def auto_updated(self, entries, catalog):
        # A background refresh only changes caches and timestamps. Leave the list
        # selection and any unsaved edits in the form untouched.
        self.entries = [dict(item) for item in entries]
        changed = self._set_catalog(catalog)
        row = next((item for item in self.entries if item["id"] == self.edit_id), None)
        self.last_update.configure(text=_last_success(row))
        self._controls()
        if changed:
            self.notice.set("原下载节点已移除，请重新选择下载方式。")

    def saved(self, entries, catalog, renames):
        self.pending = False
        self.entries = [dict(item) for item in entries]
        route_changed = self._set_catalog(catalog, renames)
        self._controls()
        self._redraw_list()
        for pos, item in enumerate(self.entries):
            if item["id"] == self.after_save:
                self.items.selection_set(pos)
                self.items.see(pos)
                self._fill(item)
                break
        else:
            self._new()
        self.notice.set("订阅列表已更新，原下载节点已移除，请重新选择下载方式。" if route_changed else "订阅列表已更新。")

    def failed(self, message):
        self.pending = False
        self._controls()
        self.notice.set(message or "操作未完成，请重试。")
