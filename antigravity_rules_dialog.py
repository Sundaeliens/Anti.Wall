"""Edit the ordered domain rules shared by the system proxy and TUN."""

from pathlib import Path
import re
import tkinter as tk
from tkinter import ttk

from antigravity_brand import ICON_PATH
from antigravity_system import normalize_domain, validate_rules


_SHARED_HOSTS = ("accounts.google.com", "oauth2.googleapis.com", "login.microsoftonline.com",
                 "login.live.com", "appleid.apple.com")
_SHARED_NOTE = "多个服务可能共用此登录域名，其他应用的登录请求也可能受影响。"


def _shared(domain, kind):
    return domain in _SHARED_HOSTS or (kind == "suffix" and any(
        host.endswith("." + domain) for host in _SHARED_HOSTS))


def _key(domain, kind):
    domain = domain.strip()
    if domain.startswith("*."):
        domain, kind = domain[2:], "suffix"
    return normalize_domain(domain), kind


def _log_domains(path, app=None):
    # Only consume the specific, structured host field. Never show raw log text.
    with Path(path).open("rb") as stream:
        stream.seek(max(0, stream.seek(0, 2) - 1024 * 1024))
        lines = stream.read().decode("utf-8", "replace").splitlines()
    seen = set()
    for line in reversed(lines):
        fields = line.split(" | ")
        if len(fields) < 5 or fields[2] != "观察到代理连接" or (app and fields[1] != app):
            continue
        match = re.fullmatch(r"目标=([A-Za-z0-9.-]{1,253})(?::\d{1,5})?", fields[4])
        if not match:
            continue
        host = match[1].lower().rstrip(".")
        if host in seen or re.search(r"\bsk-[a-z0-9]{8}", host):
            continue
        try:
            host = normalize_domain(host)
        except ValueError:
            continue
        seen.add(host)
        yield host


def _candidates(lines, rules, kind):
    seen = {(r["domain"], r["kind"]) for r in rules}
    result, invalid, duplicates = [], 0, 0
    for text in lines:
        if not text.strip() or text.lstrip().startswith("#"):
            continue
        try:
            key = _key(text, kind)
        except ValueError:
            invalid += 1
            continue
        if key in seen:
            duplicates += 1
        else:
            result.append(key)
            seen.add(key)
    return result, invalid, duplicates


def _shadow(rules):
    """Return the first enabled rule hidden by an earlier suffix."""
    suffixes = {}
    for i, rule in enumerate(rules, 1):
        if not rule["enabled"]:
            continue
        parts = rule["domain"].split(".")
        for start in range(len(parts)):
            parent = ".".join(parts[start:])
            if parent in suffixes:
                return f"第 {i} 条可能被第 {suffixes[parent]} 条覆盖，可在全部规则中调整顺序。"
        if rule["kind"] == "suffix":
            suffixes[rule["domain"]] = i
    return ""


def _show(dialog, owner):
    dialog.iconbitmap(str(ICON_PATH))
    dialog.transient(owner)
    dialog.resizable(False, False)
    dialog.update_idletasks()
    x = owner.winfo_rootx() + (owner.winfo_width() - dialog.winfo_reqwidth()) // 2
    y = owner.winfo_rooty() + (owner.winfo_height() - dialog.winfo_reqheight()) // 2
    dialog.geometry(f"{dialog.winfo_reqwidth()}x{dialog.winfo_reqheight()}+{x}+{max(32, y)}")
    dialog.deiconify()
    dialog.grab_set()


def _table(parent, columns, height):
    box = ttk.Frame(parent)
    box.pack(fill="both", expand=True, pady=8)
    tree = ttk.Treeview(box, columns=[c[0] for c in columns], show="headings",
                        height=height, selectmode="browse")
    for title, width, anchor in columns:
        tree.heading(title, text=title, anchor=anchor)
        tree.column(title, width=width, anchor=anchor, stretch=title == "域名")
    scroll = ttk.Scrollbar(box, command=tree.yview)
    scroll.pack(side="right", fill="y")
    tree.configure(yscrollcommand=scroll.set)
    tree.pack(fill="both", expand=True)
    return tree


class RulesDialog(tk.Toplevel):
    def __init__(self, owner, submit, apps, states, rules, log_path, client=None):
        super().__init__(owner)
        self.withdraw()
        self.submit, self.apps, self.states = submit, apps, states
        self.client, self.log_path = client, log_path
        self.rules = [dict(rule) for rule in rules]
        self.edit = None
        self.pending = False
        self.names = {"system": "系统节点", "direct": "直连", "reject": "阻止"}
        self.names.update({key: app["name"] for key, app in apps.items()})
        self.targets = list(self.names)
        self.scopes = [None, *apps]
        self.search = tk.StringVar(self)
        self.domain = tk.StringVar(self)
        self.kind = tk.StringVar(self)
        self.flags = {key: tk.BooleanVar(self) for key in ("enabled", "global", "follow_off", "fail_closed")}
        title = "域名规则"
        self.title(title)
        main = ttk.Frame(self, padding=(18, 14))
        main.pack(fill="both", expand=True)
        head = ttk.Frame(main)
        head.pack(fill="x")
        ttk.Label(head, text=title, width=1, style="Heading.TLabel").pack(side="left", fill="x", expand=True)
        ttk.Button(head, text="从日志选择", command=lambda: self._import(True)).pack(side="right")
        ttk.Button(head, text="批量导入", command=lambda: self._import(False)).pack(side="right", padx=8)
        self.bulk = []
        for label, enabled in (("停用该应用全部规则", False), ("启用该应用全部规则", True)):
            button = ttk.Button(head, text=label, command=lambda on=enabled: self._enable_all(on))
            self.bulk.append(button)
        ttk.Separator(main).pack(fill="x", pady=12)
        middle = ttk.Frame(main)
        middle.pack(fill="both", expand=True)
        left = ttk.Frame(middle)
        left.pack(side="left", fill="both", expand=True)
        bar = ttk.Frame(left)
        bar.pack(fill="x")
        self.scope = ttk.Combobox(bar, state="readonly", width=16,
                                  values=["全部规则", *(self.names[k] for k in apps)])
        self.scope.current(self.scopes.index(client))
        self.scope.pack(side="left", padx=(0, 10))
        self.scope.bind("<<ComboboxSelected>>", self._change_scope)
        ttk.Label(bar, text="搜索", style="Muted.TLabel").pack(side="left", padx=(0, 6))
        ttk.Entry(bar, textvariable=self.search, width=10).pack(side="left", fill="x", expand=True)
        ttk.Button(bar, text="＋ 新增规则", command=self._new).pack(side="right", padx=(8, 0))
        self.tree = _table(left, [("优先", 52, "center"), ("域名", 204, "w"), ("匹配", 54, "center"),
                                  ("去向", 123, "w"), ("状态", 66, "center")], 8)
        self.tree.tag_configure("off", foreground="#8197af")
        self.tree.bind("<<TreeviewSelect>>", self._select)
        actions = ttk.Frame(left)
        actions.pack(fill="x")
        self.actions = []
        for label, command in (("上移", lambda: self._move(-1)), ("下移", lambda: self._move(1)),
                               ("删除", self._delete)):
            button = ttk.Button(actions, text=label, command=command, width=5)
            button.pack(side="left", padx=(0, 6))
            self.actions.append(button)
        self.count = ttk.Label(actions, style="Muted.TLabel")
        self.count.pack(side="right")
        ttk.Separator(middle, orient="vertical").pack(side="left", fill="y", padx=16)
        form = ttk.Frame(middle)
        form.pack(side="left", fill="both")
        self.heading = ttk.Label(form, style="Section.TLabel")
        self.heading.pack(anchor="w")
        self.entry = ttk.Entry(form, textvariable=self.domain, width=34)
        self.entry.pack(fill="x", pady=(8, 4))
        self.entry.bind("<Return>", lambda event: self._apply())
        kinds = ttk.Frame(form)
        kinds.pack(fill="x")
        for label, key in (("精确域名", "exact"), ("后缀（含子域名）", "suffix")):
            ttk.Radiobutton(kinds, text=label, variable=self.kind, value=key).pack(side="left", padx=(0, 8))
        ttk.Label(form, text="流量去向", style="Muted.TLabel").pack(anchor="w", pady=(9, 4))
        self.target = ttk.Combobox(form,
                                   values=[f"跟随 {self.names[k]}" if k in apps else self.names[k]
                                           for k in self.targets])
        self.target.pack(fill="x")
        self.target.bind("<<ComboboxSelected>>", self._target_changed)
        self.node = ttk.Label(form, style="Muted.TLabel", width=30, anchor="w")
        self.node.pack(fill="x", pady=(4, 8))
        self.options = {}
        for key, label in (("enabled", "启用此规则"), ("global", "全局模式仍使用此规则"),
                           ("follow_off", "应用代理关闭时仍跟随所选节点"),
                           ("fail_closed", "节点不可用时阻止连接")):
            button = ttk.Checkbutton(form, text=label, variable=self.flags[key])
            button.pack(anchor="w", pady=1)
            self.options[key] = button
        self.apply = ttk.Button(form, command=self._apply)
        self.apply.pack(fill="x", side="bottom", pady=(10, 0))
        ttk.Separator(main).pack(fill="x", pady=12)
        foot = ttk.Frame(main)
        foot.pack(fill="x")
        self.notice = ttk.Label(foot, width=58, wraplength=540, style="Muted.TLabel")
        self.notice.pack(side="left", fill="x", expand=True)
        self.save = ttk.Button(foot, text="保存规则", style="Primary.TButton", command=self._save)
        self.save.pack(side="right")
        ttk.Button(foot, text="取消", command=self._close).pack(side="right", padx=8)
        self.protocol("WM_DELETE_WINDOW", self._close)
        self.bind("<Escape>", lambda event: self._close())
        self.search.trace_add("write", lambda *_: self._render())
        self.domain.trace_add("write", self._login_hint)
        self.kind.trace_add("write", self._login_hint)
        self._show_scope()
        _show(self, owner)
        self.entry.focus_set()

    def _close(self):
        if not self.pending:
            self.destroy()

    def _note(self, text="", warn=False):
        self.notice.configure(text=text or "系统代理与 TUN 共用域名规则，TUN 优先匹配应用进程。保存后生效。",
                              foreground="#aa5200" if warn else "#346391")

    def _change_scope(self, event):
        client = self.scopes[self.scope.current()]
        if client == self.client:
            return
        # Validate the current form against its original target before switching.
        if self.pending or not self._commit_draft():
            self.scope.current(self.scopes.index(self.client))
            return
        self.client = client
        self._show_scope()

    def _show_scope(self):
        self.target.configure(state="disabled" if self.client else "readonly")
        for button in self.bulk:
            if self.client:
                button.pack(side="right", padx=(8, 0))
            else:
                button.pack_forget()
        self._new()

    def _login_hint(self, *_):
        domain = self.domain.get().strip().lower().rstrip(".")
        kind = "suffix" if domain.startswith("*.") else self.kind.get()
        if _shared(domain.removeprefix("*."), kind):
            self._note(_SHARED_NOTE, True)
        elif self.notice["text"] == _SHARED_NOTE:
            self._note()

    def _render(self, message="", shared=False):
        term = self.search.get().strip().casefold()
        self.tree.delete(*self.tree.get_children())
        total = 0
        self.visible = []
        for i, r in enumerate(self.rules):
            if self.client and r["target"] != self.client:
                continue
            total += 1
            name = self.names[r["target"]]
            if term and term not in f"{r['domain']} {name}".casefold():
                continue
            self.visible.append(i)
            self.tree.insert("", "end", iid=str(i), tags=() if r["enabled"] else ("off",),
                             values=(i + 1, r["domain"], "精确" if r["kind"] == "exact" else "后缀",
                                     name, "启用" if r["enabled"] else "停用"))
        self.count.configure(text=f"显示 {len(self.visible)} / 共 {total} 条")
        for button in self.bulk:
            button.configure(state="normal" if self.client and total else "disabled")
        if self.edit in self.visible:
            self.tree.selection_set(str(self.edit))
            self.tree.focus(str(self.edit))
            self.tree.see(str(self.edit))
        self._buttons()
        warning = _SHARED_NOTE if shared else _shadow(self.rules)
        self._note(warning or message, bool(warning))

    def _buttons(self):
        pos = self.visible.index(self.edit) if self.edit in self.visible else -1
        for button, active in zip(self.actions, (pos > 0, 0 <= pos < len(self.visible) - 1, pos >= 0)):
            button.configure(state="normal" if active else "disabled")

    def _target_changed(self, event=None):
        target = self.targets[self.target.current()]
        current = self.states.get(target, {})
        choice = current.get("choice")
        if target in self.apps:
            prefix = "当前节点" if current.get("enabled") else "已选节点"
            text = f"{prefix} · {choice[1]}" if choice else "尚未选择应用节点"
        else:
            text = {"direct": "不经过代理节点", "reject": "拒绝与该域名建立连接",
                    "system": "随系统代理所选节点变化"}[target]
        self.node.configure(text=text)
        for key in ("follow_off", "fail_closed"):
            self.options[key].configure(state="normal" if target in self.apps else "disabled")

    def _load(self, index):
        self.edit = index
        rule = self.rules[index] if index is not None else {}
        self.heading.configure(text=f"编辑第 {index + 1} 条" if rule else "添加域名")
        self.apply.configure(text="更新此条" if rule else "加入列表")
        self.domain.set(rule.get("domain", ""))
        self.kind.set(rule.get("kind", "exact"))
        self.target.current(self.targets.index(rule.get("target", self.client or "system")))
        for key, flag in self.flags.items():
            flag.set(rule.get(key, key != "global"))
        self._target_changed()

    def _new(self):
        self._load(None)
        self._render()
        self.entry.focus_set()

    def _rule_options(self):
        return dict(target=self.targets[self.target.current()], **{key: flag.get() for key, flag in self.flags.items()})

    def _select(self, event=None):
        selected = self.tree.selection()
        if self.pending or not selected or int(selected[0]) == self.edit:
            return
        index = int(selected[0])
        before = self.rules
        if not self._commit_draft():
            self.tree.selection_remove(*selected)
            if self.edit in self.visible:
                self.tree.selection_set(str(self.edit))
            return
        if len(before) < len(self.rules):
            index = self.rules.index(before[index])
        self._load(index)
        if before != self.rules:
            self._render()
        else:
            self._buttons()

    def _insert_at(self, target):
        if target in self.apps:
            for i, rule in enumerate(self.rules):
                if rule["target"] not in self.apps:
                    return i
        return len(self.rules)

    def _commit_draft(self, required=False):
        if not required and self.edit is None and not self.domain.get().strip():
            return True
        try:
            domain, kind = _key(self.domain.get(), self.kind.get())
            rule = dict(domain=domain, kind=kind, **self._rule_options())
            for i, existing in enumerate(self.rules):
                if i != self.edit and (existing["domain"], existing["kind"]) == (domain, kind):
                    target = self.names[existing["target"]]
                    self._note(f"与第 {i + 1} 条重复，已有去向为「{target}」。请编辑原规则。", True)
                    return False
            updated = self.rules.copy()
            if self.edit is None:
                updated.insert(self._insert_at(rule["target"]), rule)
            else:
                updated[self.edit] = rule
            self.rules = validate_rules(updated, self.apps)
        except ValueError as exc:
            self._note(str(exc), True)
            return False
        return True

    def _apply(self):
        index = self.edit
        position = index if index is not None else self._insert_at(self.targets[self.target.current()])
        if self._commit_draft(required=True):
            self._load(index)
            if self.search.get():
                self.search.set("")
            item = self.rules[position]
            self._render("已更新列表，点击「保存规则」后生效。", _shared(item["domain"], item["kind"]))
            if index is None:
                self.tree.see(str(position))
                self.entry.focus_set()

    def _enable_all(self, enabled):
        if self.client:
            for rule in self.rules:
                if rule["target"] == self.client:
                    rule["enabled"] = enabled
            if self.edit is not None:
                self.flags["enabled"].set(enabled)
            action = "启用" if enabled else "停用"
            self._render(f"已{action}该应用的所有规则（含搜索隐藏项），保存后生效。")

    def _delete(self):
        del self.rules[self.edit]
        self._new()

    def _move(self, delta):
        if self._commit_draft():
            i = self.edit
            j = self.visible[self.visible.index(i) + delta]
            self.rules[i], self.rules[j] = self.rules[j], self.rules[i]
            self._load(j)
            self._render()

    def _import(self, from_log):
        _ImportDialog(self, from_log)

    def _append(self, selected, options):
        extra = [dict(domain=domain, kind=kind, **options) for domain, kind in selected]
        position = self._insert_at(options["target"])
        self.rules = validate_rules(self.rules[:position] + extra + self.rules[position:], self.apps)
        if self.edit is not None and self.edit >= position:
            self.edit += len(extra)
            self.heading.configure(text=f"编辑第 {self.edit + 1} 条")
        self.search.set("")
        self._render(f"已加入 {len(extra)} 条，保存后生效。", any(_shared(*pair) for pair in selected))

    def _save(self):
        if self.pending or not self._commit_draft():
            return
        self._new()
        self.pending = True
        self._locked = []
        self._lock(self)
        self._note("正在保存规则…")
        try:
            self.submit("save_rules", [dict(r) for r in self.rules], "正在保存规则…")
        except Exception as exc:
            self.failed(str(exc))

    def _lock(self, parent):
        for child in parent.winfo_children():
            if isinstance(child, ttk.Frame):
                self._lock(child)
            elif isinstance(child, (ttk.Button, ttk.Entry, ttk.Checkbutton, ttk.Radiobutton, ttk.Treeview)):
                if not child.instate(["disabled"]):
                    child.state(["disabled"])
                    self._locked.append(child)

    def failed(self, message):
        self.pending = False
        for control in self._locked:
            control.state(["!disabled"])
        self._note(message, True)


class _ImportDialog(tk.Toplevel):
    def __init__(self, owner, from_log):
        super().__init__(owner)
        self.withdraw()
        self.from_log = from_log
        self.options = owner._rule_options()
        self.kind = owner.kind.get()
        self.items = []
        self.checked = set()
        self.title("从连接日志选择域名" if from_log else "批量导入域名")
        main = ttk.Frame(self, padding=(16, 14))
        main.pack(fill="both", expand=True)
        header = ttk.Frame(main)
        header.pack(fill="x")
        ttk.Label(header, text=self.title(), style="Section.TLabel").pack(side="left")
        ttk.Label(header, text=f"去向 · {owner.target.get()}", width=1, anchor="e",
                  style="Muted.TLabel").pack(side="right", fill="x", expand=True)
        self.only_app = tk.BooleanVar(self, value=bool(owner.client))
        if from_log:
            tools = ttk.Frame(main)
            tools.pack(fill="x", pady=(8, 0))
            ttk.Label(tools, text="仅展示最近日志中的域名，点击行勾选。", style="Muted.TLabel").pack(side="left")
            if owner.client:
                ttk.Checkbutton(tools, text="仅当前应用", variable=self.only_app,
                                command=self._preview).pack(side="right")
        else:
            ttk.Label(main, text="每行一个域名，*.example.com 包含根域名和所有子域名。",
                      style="Muted.TLabel").pack(anchor="w", pady=(8, 4))
            tools = ttk.Frame(main)
            tools.pack(fill="x")
            self.input = tk.Text(tools, height=4, width=34, wrap="none", font=("Consolas", 10),
                                 relief="flat", highlightthickness=1, highlightbackground="#bad7f5",
                                 highlightcolor="#1765c1", padx=6, pady=4)
            self.input.pack(side="left", fill="x", expand=True)
            ttk.Button(tools, text="预览", command=self._preview, width=6).pack(side="right", padx=(8, 0))
            self.input.bind("<<Modified>>", self._changed)
        self.tree = _table(main, [("选择", 62, "center"), ("域名", 382, "w"), ("匹配", 74, "center")],
                           9 if from_log else 6)
        self.tree.bind("<Button-1>", self._toggle)
        self.tree.bind("<space>", self._toggle)
        self.info = ttk.Label(main, style="Muted.TLabel", wraplength=525)
        self.info.pack(anchor="w")
        actions = ttk.Frame(main)
        actions.pack(fill="x", pady=(10, 0))
        for label, enabled in (("全选", True), ("清空", False)):
            ttk.Button(actions, text=label, width=5, command=lambda on=enabled: self._all(on)).pack(
                side="left", padx=(0, 6))
        self.add = ttk.Button(actions, style="Primary.TButton", command=self._add, state="disabled",
                              text="加入所选（0）", width=14)
        self.add.pack(side="right")
        ttk.Button(actions, text="取消", command=self._close, width=5).pack(side="right", padx=8)
        self.protocol("WM_DELETE_WINDOW", self._close)
        self.bind("<Escape>", lambda event: self._close())
        if from_log:
            self._preview()
        else:
            self.info.configure(text="预览时自动跳过重复项和无效行。")
        _show(self, owner)
        if not from_log:
            self.input.focus_set()

    def _close(self):
        self.destroy()
        self.master.grab_set()

    def _changed(self, event):
        if self.input.edit_modified():
            self.input.edit_modified(False)
            self.add.configure(state="disabled")
            self.items = []
            self.tree.delete(*self.tree.get_children())
            self._all(False)
            self.info.configure(text="请点击「预览」检查域名。")

    def _preview(self):
        self.tree.delete(*self.tree.get_children())
        self.items = []
        try:
            if self.from_log:
                app = self.master.names[self.master.client] if self.only_app.get() else None
                lines = _log_domains(self.master.log_path, app)
            else:
                lines = self.input.get("1.0", "end").splitlines()
            self.items, invalid, duplicates = _candidates(lines, self.master.rules, self.kind)
        except OSError:
            self.info.configure(text="尚未生成连接日志，或当前无法读取。")
        else:
            warning = any(_shared(*pair) for pair in self.items)
            text = f"可添加 {len(self.items)} 条，已跳过重复 {duplicates} 条、无效 {invalid} 条。"
            self.info.configure(text=text + ("含多服务共用的登录域名。" if warning else ""),
                                foreground="#aa5200" if warning else "#346391")
        for i, (host, kind) in enumerate(self.items):
            self.tree.insert("", "end", iid=str(i), values=("", host, "后缀" if kind == "suffix" else "精确"))
        self._all(not self.from_log)

    def _update_count(self):
        self.add.configure(text=f"加入所选（{len(self.checked)}）", state="normal" if self.checked else "disabled")

    def _all(self, on):
        self.checked = set(range(len(self.items))) if on else set()
        for row in self.tree.get_children():
            self.tree.set(row, "选择", "☑" if on else "☐")
        self._update_count()

    def _toggle(self, event):
        row = self.tree.focus() if event.keysym == "space" else self.tree.identify_row(event.y)
        if row:
            self.checked.symmetric_difference_update({int(row)})
            self.tree.set(row, "选择", "☑" if int(row) in self.checked else "☐")
            self._update_count()

    def _add(self):
        try:
            self.master._append([self.items[i] for i in sorted(self.checked)], self.options)
        except ValueError as exc:
            self.info.configure(text=str(exc))
        else:
            self._close()
