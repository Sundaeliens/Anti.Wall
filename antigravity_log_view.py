"""Non-modal viewer for the rotating connection journal."""

from datetime import date, datetime
from itertools import groupby
import os
from pathlib import Path
import subprocess
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from antigravity_brand import ICON_PATH
from antigravity_log_records import (CATEGORIES, files_for, history, parse_line,
                                     retention, save_retention, summary)


def _open_log(path):
    if os.name != "nt":
        return path.open("rb")
    import _winapi
    import msvcrt

    # A polling reader must allow the journal to rename its file during rotation.
    share_read_write_delete = 0x7
    handle = _winapi.CreateFile(str(path), _winapi.GENERIC_READ, share_read_write_delete,
                                0, _winapi.OPEN_EXISTING, 0, 0)
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except OSError:
        _winapi.CloseHandle(handle)
        raise
    return os.fdopen(fd, "rb")


class LogTail:
    def __init__(self, path):
        self.path = Path(path)
        self.version = None
        self.contents = b""

    def read(self):
        with _open_log(self.path) as stream:
            stat = os.fstat(stream.fileno())
            version = (stat.st_dev, stat.st_ino, stat.st_mtime_ns, stat.st_size)
            if version == self.version:
                return False, ""
            # Read only new bytes on append. Recheck the tail in case a
            # writer truncated and reused the same file between refreshes.
            prior = self.contents
            if self.version and self.version[:2] == version[:2] and stat.st_size > self.version[3]:
                start = max(0, len(prior) - 128)
                stream.seek(start)
                if stream.read(len(prior) - start) == prior[start:]:
                    data = prior + stream.read()
                else:
                    stream.seek(0)
                    data = stream.read()
            else:
                data = stream.read()
        # The writer appends one UTF-8 line at a time. A line can still be
        # incomplete if a write overlaps this read.
        data = data[:data.rfind(b"\n") + 1]
        replaced = (self.version is None or self.version[:2] != version[:2]
                    or not data.startswith(self.contents))
        addition = data if replaced else data[len(self.contents):]
        self.version, self.contents = version, data
        return replaced, addition.decode("utf-8", errors="replace")


class LogView(tk.Toplevel):
    def __init__(self, root, path):
        super().__init__(root)
        self.base = Path(path)
        self.tail = LogTail(self.base)
        self.tails = {}
        self.visible = []
        self.filters_changed = True
        self.day = date.today()
        self.names = set()
        self.only_errors = tk.BooleanVar(self, False)
        self.auto = tk.BooleanVar(self, True)
        self.search = tk.StringVar(self)
        self.days = tk.StringVar(self, str(retention(self.base.parent)))
        self.timer = None
        self.title("Anti.Wall · 连接日志")
        self.iconbitmap(str(ICON_PATH))
        self.transient(root)
        self.geometry(f"{min(1020, self.winfo_screenwidth() - 32)}x{min(540, self.winfo_screenheight() - 84)}")
        self.bind("<Escape>", lambda _event: self.destroy())
        self.protocol("WM_DELETE_WINDOW", self.destroy)

        toolbar = ttk.Frame(self, padding=(12, 10, 12, 0))
        toolbar.pack(fill="x")
        toolbar.columnconfigure(3, weight=1)
        self.when = ttk.Combobox(toolbar, state="readonly", width=12, values=["今天"])
        self.app = ttk.Combobox(toolbar, state="readonly", width=16, values=["全部应用"])
        self.category = ttk.Combobox(toolbar, state="readonly", width=10, values=["全部类型", *CATEGORIES])
        for col, combo in enumerate((self.when, self.app, self.category)):
            combo.grid(row=0, column=col, padx=(0, 6), sticky="ew")
            combo.current(0)
            combo.bind("<<ComboboxSelected>>", self._filter)
        box = ttk.Entry(toolbar, textvariable=self.search, width=12)
        box.grid(row=0, column=3, sticky="ew")
        box.bind("<Control-a>", lambda _: box.selection_range(0, "end"))
        ttk.Button(toolbar, text="清空搜索", width=8, command=lambda: self.search.set("")).grid(
            row=0, column=4, padx=5)
        self.search.trace_add("write", self._filter)
        ttk.Checkbutton(toolbar, text="仅异常", variable=self.only_errors, command=self._filter).grid(
            row=0, column=5, padx=4)
        ttk.Checkbutton(toolbar, text="自动滚动", variable=self.auto).grid(row=0, column=6)
        self._dates()
        body = ttk.Frame(self, padding=(12, 10))
        body.pack(fill="both", expand=True)
        body.rowconfigure(0, weight=1)
        body.columnconfigure(0, weight=1)
        self.text = tk.Text(body, state="disabled", wrap="none", background="white",
                            foreground="#12345a", selectbackground="#c9e4ff",
                            selectforeground="#12345a", highlightbackground="#bad7f5",
                            highlightcolor="#3988dc", borderwidth=0, highlightthickness=1,
                            font=("Microsoft YaHei UI", 10), padx=6, pady=4, width=1, height=1)
        self.text.grid(row=0, column=0, sticky="nsew")
        self.text.tag_configure("issue", foreground="#ad301d", background="#fff4eb")
        vertical = ttk.Scrollbar(body, orient="vertical", command=self.text.yview)
        horizontal = ttk.Scrollbar(body, orient="horizontal", command=self.text.xview)
        vertical.grid(row=0, column=1, sticky="ns")
        horizontal.grid(row=1, column=0, sticky="ew")
        self.text.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
        footer = ttk.Frame(body)
        footer.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(7, 0))
        self.notice = ttk.Label(footer, style="Muted.TLabel")
        self.notice.pack(side="left")
        ttk.Button(footer, text="打开日志文件", command=self.open_file).pack(side="right")
        ttk.Button(footer, text="导出脱敏摘要", command=self.export).pack(side="right", padx=5)
        ttk.Button(footer, text="保存", width=5, command=self.save_days).pack(side="right", padx=(5, 12))
        ttk.Label(footer, text="天 · 异常 30 天").pack(side="right")
        ttk.Spinbox(footer, textvariable=self.days, width=3, from_=1, to=30).pack(side="right", padx=4)
        ttk.Label(footer, text="普通日志").pack(side="right")
        self.timer = self.after_idle(self.refresh)

    def _dates(self):
        try:
            days = sorted({d.isoformat() for _, _, d in history(self.base.parent) if d < self.day}, reverse=True)
        except OSError:
            days = []
        self.when.configure(values=["今天", *days])
        if self.when.get() not in days:
            self.when.current(0)

    def _filter(self, *_):
        self.filters_changed = True
        if self.timer is not None:
            self.after_cancel(self.timer)
        self.timer = self.after(130, self.refresh)

    def _update_lines(self):
        today = date.today()
        if today != self.day:
            self.day = today
            self._dates()
        day = today.isoformat() if self.when.current() == 0 else self.when.get()
        path = self.base
        if self.only_errors.get() or self.category.get() == "更新接回":
            path = self.base.parent / "history" / f"issues-{day}.log"
        elif day != today.isoformat():
            path = self.base.parent / "history" / f"normal-{day}.log"
            # Older days may have only the longer-lived incident archive left.
            if not any(file.is_file() for file in files_for(path)):
                path = path.with_name(f"issues-{day}.log")
        rebuild = self.filters_changed or self.tail.path != path
        additions = []
        tails = {}
        for source in files_for(path):
            tail = self.tails.get(source) or LogTail(source)
            try:
                replaced, addition = tail.read()
            except FileNotFoundError:
                continue
            tails[source] = tail
            rebuild = rebuild or replaced or (source != path and bool(addition))
            if addition:
                additions.extend(addition.splitlines())
        rebuild = rebuild or tails.keys() != self.tails.keys()
        self.tails = tails
        self.tail = tails.get(path) or LogTail(path)
        if not rebuild and not additions:
            return False
        if rebuild:
            lines = (line for log in tails.values()
                     for line in log.contents.decode("utf-8", errors="replace").splitlines())
            self.names = {self.app.get()} - {"全部应用"}
        else:
            lines = additions
        added = []
        needle = self.search.get().strip().casefold()
        app, category = self.app.get(), self.category.get()
        errors = self.only_errors.get()
        for line in lines:
            parsed = parse_line(line)
            if not parsed:
                continue
            _, name, _, kind, issue = parsed
            self.names.add(name)
            if ((app == "全部应用" or name == app) and (category == "全部类型" or category == kind)
                    and (not errors or issue) and (not needle or needle in line.casefold())):
                added.append((line, issue))
        self.app.configure(values=["全部应用", *sorted(self.names)])
        added = added[-6000:]
        self.text.configure(state="normal")
        if rebuild:
            self.text.delete("1.0", "end")
            self.visible = []
        excess = len(self.visible) + len(added) - 6000
        if excess > 0:
            self.text.delete("1.0", f"{excess + 1}.0")
            del self.visible[:excess]
        for issue, rows in groupby(added, key=lambda pair: pair[1]):
            block = "".join(line + "\n" for line, _ in rows)
            self.text.insert("end", block, "issue" if issue else "")
        self.text.configure(state="disabled")
        if self.auto.get():
            self.text.yview_moveto(1.0)
        self.visible.extend(added)
        self.filters_changed = False
        return True

    def refresh(self):
        self.timer = None
        when = datetime.now().strftime("%H:%M:%S")
        try:
            self._update_lines()
            message = f"显示 {len(self.visible)} 条" if self.visible else "无匹配记录"
            if len(self.visible) == 6000:
                message = "显示最近 6000 条"
        except OSError as exc:
            message = f"读取失败，稍后重试（{exc.winerror if hasattr(exc, 'winerror') else exc.errno}）"
        self.notice.configure(text=f"{when} · {message}")
        self.timer = self.after(1000, self.refresh)

    def save_days(self):
        try:
            save_retention(self.base.parent, int(self.days.get()))
        except (OSError, ValueError):
            messagebox.showerror("日志保留", "请输入 1 至 30 的整数，并确认日志目录可写。", parent=self)
            return
        messagebox.showinfo("日志保留", "已保存，下次启动或跨日写入日志时清理过期记录。", parent=self)

    def export(self):
        if not self.visible:
            messagebox.showinfo("诊断摘要", "当前筛选没有可导出的记录。", parent=self)
            return
        target = filedialog.asksaveasfilename(parent=self, title="导出当前筛选的脱敏摘要",
            defaultextension=".txt", initialfile="Anti.Wall-诊断-" + datetime.now().strftime("%Y%m%d-%H%M%S") + ".txt",
            filetypes=[("文本文件", "*.txt")])
        if target:
            try:
                with Path(target).open("x", encoding="utf-8-sig") as out:
                    out.write("\n".join(summary(line for line, _ in self.visible)) + "\n")
            except OSError:
                messagebox.showerror("诊断摘要", "未能导出，请选择可写目录和未使用的文件名。", parent=self)

    def open_file(self):
        if not self.tail.path.is_file():
            messagebox.showinfo("连接日志", "日志文件尚未生成。", parent=self)
            return
        try:
            notepad = Path(os.environ["SystemRoot"]) / "System32" / "notepad.exe"
            subprocess.Popen([str(notepad), str(self.tail.path)])
        except OSError as exc:
            messagebox.showerror("连接日志", f"打开日志失败。\n{self.tail.path}\n{exc}", parent=self)

    def destroy(self):
        if self.timer is not None:
            self.after_cancel(self.timer)
            self.timer = None
        super().destroy()
