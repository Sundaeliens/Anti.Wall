"""Non-modal viewer for the rotating connection journal."""

from datetime import datetime
import os
from pathlib import Path
import subprocess
import tkinter as tk
from tkinter import messagebox, ttk

from antigravity_brand import ICON_PATH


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
        self.tail = LogTail(path)
        self.timer = None
        self.title("Anti.Wall · 连接日志")
        self.iconbitmap(str(ICON_PATH))
        self.transient(root)
        self.geometry(f"{min(840, self.winfo_screenwidth() - 32)}x{min(440, self.winfo_screenheight() - 84)}")
        self.bind("<Escape>", lambda _event: self.destroy())
        self.protocol("WM_DELETE_WINDOW", self.destroy)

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
        self.timer = self.after_idle(self.refresh)

    def refresh(self):
        self.timer = None
        when = datetime.now().strftime("%H:%M:%S")
        try:
            replaced, addition = self.tail.read()
        except FileNotFoundError:
            message = "等待日志文件"
        except OSError as exc:
            message = f"读取失败，稍后重试（{exc.winerror if hasattr(exc, 'winerror') else exc.errno}）"
        else:
            if replaced or addition:
                follow = self.text.yview()[1] >= 0.999 or self.text.compare("end-1c", "==", "1.0")
                self.text.configure(state="normal")
                if replaced:
                    self.text.delete("1.0", "end")
                self.text.insert("end", addition)
                self.text.configure(state="disabled")
                if follow:
                    self.text.yview_moveto(1.0)
            message = "已更新" if addition else "等待新记录"
        self.notice.configure(text=f"最近检查 {when} · {message}")
        self.timer = self.after(1000, self.refresh)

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
