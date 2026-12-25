"""Scrollable application table and custom desktop-application editor."""

import base64
from collections import Counter
import ctypes
from ctypes import wintypes as wt
from datetime import datetime
import json
import os
from pathlib import Path
from queue import Empty, Queue
import stat
import struct
import subprocess
import threading
import tkinter as tk
from tkinter import filedialog, font, messagebox, ttk

from antigravity_brand import ICON_PATH
from antigravity_connection_watch import ConnectionInfo


INK = "#12345a"
MUTED = "#466788"
BLUE = "#176bc4"
SELECTED = "#cce5ff"
LINE = "#d4e3f1"
WHITE = "#ffffff"
_PRESETS = {"claude", "codex", "antigravity"}
_HEADINGS = ("应用", "已应用节点", "连接状态", "代理开关", "操作")
_NODE_LABEL = "【{}】{}"
_WIDTHS = (21, 30, 21, 9, 19)
_MODES = {"env": "标准代理环境变量", "chromium": "Chromium / Electron 启动参数"}


def _columns(frame):
    for col, weight in enumerate(_WIDTHS):
        frame.columnconfigure(col, weight=weight, uniform="app-columns")


def _fit_text(text, width, measure):
    if measure(text) <= width:
        return text
    low, high = 0, len(text)
    while low + 1 < high:
        mid = (low + high) // 2
        if measure(text[:mid] + "…") <= width:
            low = mid
        else:
            high = mid
    return text[:low] + "…"


def _alias_icon_source(path, kernel):
    """Read the executable named by a Windows Store app-execution alias."""
    import _winapi

    try:
        if path.lstat().st_reparse_tag != stat.IO_REPARSE_TAG_APPEXECLINK:
            return path
        # Open the alias itself (FILE_FLAG_OPEN_REPARSE_POINT), sharing read/write/delete.
        handle = _winapi.CreateFile(str(path), 0, 7, 0, _winapi.OPEN_EXISTING, 0x00200000, 0)
    except OSError:
        return None
    try:
        ioctl = kernel.DeviceIoControl
        ioctl.argtypes = (wt.HANDLE, wt.DWORD, wt.LPVOID, wt.DWORD, wt.LPVOID, wt.DWORD,
                          ctypes.POINTER(wt.DWORD), wt.LPVOID)
        ioctl.restype = wt.BOOL
        buffer = ctypes.create_string_buffer(16384)
        used = wt.DWORD()
        if not ioctl(handle, 0x000900A8, None, 0, buffer, len(buffer), ctypes.byref(used), None):
            return None
        # FSCTL_GET_REPARSE_POINT: 8-byte header, 4-byte version, then UTF-16
        # package name, application ID and the registered executable path.
        if used.value < 12:
            return None
        tag, length = struct.unpack_from("<IH", buffer)
        if tag != stat.IO_REPARSE_TAG_APPEXECLINK or not 4 < length <= used.value - 8:
            return None
        try:
            fields = buffer[12:8 + length].decode("utf-16-le").split("\0")
        except UnicodeDecodeError:
            return None
        return Path(fields[2]) if len(fields) >= 3 and fields[2] else None
    finally:
        _winapi.CloseHandle(handle)


def _icon_pixels(path, size):
    """Extract an embedded Windows icon without launching the application."""
    if os.name != "nt" or not path:
        return None
    path = Path(path)
    if not path.is_absolute() or path.anchor.startswith("\\\\"):
        return None
    kernel, shell, user, gdi = (ctypes.WinDLL(lib) for lib in ("kernel32", "shell32", "user32", "gdi32"))
    def bind(dll, name, result, *args):
        fn = getattr(dll, name)
        fn.argtypes, fn.restype = args, result
        return fn

    drive_type = bind(kernel, "GetDriveTypeW", wt.UINT, wt.LPCWSTR)
    if drive_type(str(path.anchor)) != 3:
        return None
    path = _alias_icon_source(path, kernel)
    if not path or not path.is_absolute() or path.anchor.startswith("\\\\") or drive_type(str(path.anchor)) != 3:
        return None
    ptr = ctypes.POINTER
    extract = bind(shell, "ExtractIconExW", wt.UINT, wt.LPCWSTR, ctypes.c_int, ptr(wt.HICON), ptr(wt.HICON), wt.UINT)
    handle = wt.HICON()
    if not extract(str(path), 0, None, ctypes.byref(handle), 1) or not handle:
        return None
    destroy = bind(user, "DestroyIcon", wt.BOOL, wt.HICON)
    create_dc = bind(gdi, "CreateCompatibleDC", wt.HDC, wt.HDC)
    delete_dc = bind(gdi, "DeleteDC", wt.BOOL, wt.HDC)
    select_obj = bind(gdi, "SelectObject", wt.HANDLE, wt.HDC, wt.HANDLE)
    delete_obj = bind(gdi, "DeleteObject", wt.BOOL, wt.HANDLE)
    make_bitmap = bind(gdi, "CreateDIBSection", wt.HBITMAP, wt.HDC, wt.LPVOID, wt.UINT,
                       ptr(ctypes.c_void_p), wt.HANDLE, wt.DWORD)
    draw = bind(user, "DrawIconEx", wt.BOOL, wt.HDC, ctypes.c_int, ctypes.c_int, wt.HICON,
                ctypes.c_int, ctypes.c_int, wt.UINT, wt.HBRUSH, wt.UINT)
    dc, bitmap, previous = None, None, None
    try:
        header = struct.pack("<IiiHHIIiiII", 40, size, -size, 1, 32, 0, 0, 0, 0, 0, 0)
        info = ctypes.create_string_buffer(header)
        dc = create_dc(None)
        pixels = ctypes.c_void_p()
        bitmap = make_bitmap(dc, info, 0, ctypes.byref(pixels), None, 0) if dc else None
        if not bitmap or not pixels:
            return None
        previous = select_obj(dc, bitmap)
        ctypes.memset(pixels, 255, size * size * 4)
        if not draw(dc, 0, 0, handle, size, size, 0, None, 3):
            return None
        gdi.GdiFlush()
        bgra = ctypes.string_at(pixels, size * size * 4)
        rgb = bytearray(size * size * 3)
        rgb[0::3], rgb[1::3], rgb[2::3] = bgra[2::4], bgra[1::4], bgra[0::4]
        return f"P6\n{size} {size}\n255\n".encode() + rgb
    finally:
        if previous:
            select_obj(dc, previous)
        if bitmap:
            delete_obj(bitmap)
        if dc:
            delete_dc(dc)
        destroy(handle)


def _connection_status(enabled, pending, info):
    if pending:
        return "◌ 正在开启", MUTED
    if not enabled:
        return "● 未开启", "#718195"
    if info.alert and info.children and info.alert.text == "子进程外联":
        if info.recovery:
            return f"◌ 接回中 · {info.recovery}", "#9b5312"
        return ("● 已连接 · 子进程外联" if info.connected else "● 子进程外联"), "#9b5312"
    if info.alert:
        return f"● {info.alert.text}", "#9b5312" if info.alert.check_only else "#b42318"
    if info.recovery:
        return f"◌ 接回中 · {info.recovery}", "#9b5312"
    if info.sampling_failed:
        return "○ 采样失败", "#9b5312"
    if info.connected:
        return "● 已连接", "#11744d"
    if info.last_connected is not None:
        return "● 空闲", BLUE
    return "○ 等待连接", MUTED


class _AppRow(tk.Frame):
    def __init__(self, owner, app_id):
        super().__init__(owner.body, height=owner.row_height, background=WHITE, takefocus=1,
                         highlightthickness=1, highlightcolor=BLUE, highlightbackground=LINE)
        self.owner, self.app_id = owner, app_id
        self.signature = self.icon_path = None
        self.image = None
        self.grid_propagate(False)
        self.rowconfigure(0, weight=1)
        _columns(self)
        self.accent = tk.Frame(self, width=5, background=WHITE)
        self.accent.place(x=0, y=0, relheight=1)
        self.name_cell = tk.Frame(self, background=WHITE)
        self.name_cell.grid(row=0, column=0, sticky="nsew", padx=(7, 0))
        self.icon = tk.Label(self.name_cell, bd=0, width=2, fg=BLUE, background=WHITE)
        self.icon.pack(side="left", padx=(0, 5))
        self.name = tk.Label(self.name_cell, anchor="w", width=1, fg=INK,
                             font=("Microsoft YaHei UI", 10, "bold"))
        self.name.pack(side="left", fill="both", expand=True)
        self.choice = None
        self.node = tk.Label(self, width=1, anchor="w", fg=INK, font=owner.node_font, bd=0, padx=3)
        self.node.bind("<Configure>", self.display_node)
        self.status = tk.Label(self, width=1, anchor="w")
        for i, label in enumerate((self.node, self.status), 1):
            label.grid(row=0, column=i, sticky="nsew", padx=3)
        self.toggle = tk.Canvas(self, width=42, height=22, bd=0, highlightthickness=1,
                                highlightcolor=BLUE, takefocus=1)
        self.toggle.grid(row=0, column=3)
        self.track = self.toggle.create_line(11, 11, 30, 11, width=18, capstyle="round")
        self.thumb = self.toggle.create_oval(4, 4, 18, 18, fill=WHITE, outline=WHITE)
        self.actions = tk.Frame(self)
        self.actions.grid(row=0, column=4, sticky="w", padx=(3, 1))
        self.launch = ttk.Button(self.actions, text="启动", width=0, style="AppRow.TButton",
                                 command=lambda: owner.on_launch(app_id))
        self.launch.pack(side="left")
        self.more = ttk.Button(self.actions, text="···", width=2, style="AppRow.TButton", command=self.popup)
        self.more.pack(side="left", padx=(4, 0))
        self.rules = ttk.Button(self.actions, text="规则", width=0, style="AppRow.TButton",
                                command=lambda: owner.on_rules(app_id))
        if owner.on_rules:
            self.rules.pack(side="left", padx=(4, 0))
        self.details = ttk.Button(self.actions, text="详情", width=0, style="AppRow.TButton",
                                  command=self.show_connection)
        self.details.pack(side="left", padx=(4, 0))
        # Keep all actions visible when Windows scales the button text.
        action_width = sum(button.winfo_reqwidth() + 4 for button in self.actions.pack_slaves())
        self.columnconfigure(4, minsize=action_width)
        owner.header.columnconfigure(4, minsize=action_width)
        self.cells = (self, self.name_cell, self.icon, self.name, self.node, self.status, self.accent)
        for widget in self.cells:
            widget.bind("<Button-1>", self.select)
            widget.configure(cursor="hand2")
        for widget in (*self.cells, self.toggle, self.actions, self.launch, self.more, self.rules, self.details):
            widget.bind("<MouseWheel>", owner.wheel, add="+")
            widget.bind("<FocusIn>", lambda event: owner.reveal(self), add="+")
        for key in ("<Button-1>", "<Return>", "<space>"):
            self.toggle.bind(key, self.toggle_proxy)
        self.bind("<Return>", self.select)
        self.bind("<space>", self.select)
        self.bind("<Up>", lambda event: owner.move(self.app_id, -1))
        self.bind("<Down>", lambda event: owner.move(self.app_id, 1))
        self.available = self.preset = False

    def select(self, event=None):
        if self.available:
            self.focus_set()
            self.owner.on_select(self.app_id)
        return "break"

    def toggle_proxy(self, event):
        if self.available:
            self.owner.on_toggle(self.app_id)
        return "break"

    def display_node(self, event=None):
        if not self.choice:
            self.node.configure(text="未选节点")
            return
        group, node = self.choice
        measure = self.owner.node_font.measure
        width = self.node.winfo_width() - 2 * int(self.node["padx"]) - measure(_NODE_LABEL.format("", ""))
        if width > 0:
            # Share the space on long names and keep both parts identifiable.
            group = _fit_text(group, max(width * 2 // 5, width - measure(node)), measure)
            node = _fit_text(node, width - measure(group), measure)
        self.node.configure(text=_NODE_LABEL.format(group, node))

    def show_connection(self):
        info = self.observation
        address = f"127.0.0.1:{self.port}" if self.port else "未配置"
        node = _NODE_LABEL.format(*self.choice) if self.choice else "未选节点"
        lines = [f"连接状态    {self.status_text}", f"专用端口    {address}", f"已保存节点    {node}"]
        if self.enabled:
            if info.recovery and info.alert:
                lines.append(f"自动接回    {info.recovery}")
            if info.sampling_failed:
                lines.append("进程采样失败，暂时无法确认连接状态。")
            if info.last_connected is not None:
                stamp = datetime.fromtimestamp(info.last_connected).strftime("%m-%d %H:%M:%S")
                lines.append(f"最近观察到专用连接    {stamp}")
            else:
                lines.append("本次尚未观察到专用连接。")
            if info.children:
                lines.append("外部子进程    " + "、".join(info.children[:5]))
                lines.append("子进程外联不代表主程序直连。可在连接日志中按进程名核对。")
            if info.alert and info.alert.text != "子进程外联":
                lines.append("发现专用端口以外的连接，请查看连接日志核对代理链。")
            lines.append("\n这里仅检查应用与本机专用端口的连接。\n出口 IP 和目标服务可用性需另行确认。")
        messagebox.showinfo(f"{self.name['text']} · 连接详情", "\n".join(lines), parent=self.winfo_toplevel())

    def popup(self):
        if not self.available:
            return
        menu = tk.Menu(self, tearoff=False)
        menu.add_command(label="安装路径…" if self.preset else "编辑应用…",
                         command=lambda: self.owner.on_edit(self.app_id))
        if not self.preset:
            menu.add_command(label="移除应用…", command=lambda: self.owner.on_remove(self.app_id))
        menu.bind("<Unmap>", lambda event: self.after_idle(menu.destroy))
        try:
            menu.tk_popup(self.more.winfo_rootx(), self.more.winfo_rooty() + self.more.winfo_height())
        finally:
            menu.grab_release()

    def update_row(self, app, state, selected, available, pending, observed):
        enabled = bool(state.get("enabled"))
        choice = state.get("choice")
        name = app.get("name") or self.app_id
        path = str(app.get("path") or "")
        port = state.get("port") or app.get("port")
        self.preset = self.app_id in _PRESETS or app.get("kind") == "preset"
        self.available = available
        self.enabled, self.port = enabled, port
        if self.signature is None or self.choice != choice:
            self.choice = choice
            self.display_node()
        self.observation = observed if enabled and observed and observed.choice == choice else ConnectionInfo()
        self.status_text, color = _connection_status(enabled, pending, self.observation)
        if state.get("isolated") and not enabled and not pending:
            self.status_text, color = "● 已停止放行 · 待校验", "#b42318"
        signature = (enabled, name, path, selected, available, self.status_text, color)
        if self.signature == signature:
            return
        self.signature = signature
        bg = SELECTED if selected else WHITE
        self.configure(bg=bg, highlightbackground=BLUE if selected else LINE)
        for widget in (*self.cells[1:], self.actions):
            widget.configure(bg=bg)
        self.accent.configure(bg=BLUE if selected else WHITE)
        self.icon.configure(fg=BLUE)
        if path != self.icon_path:
            self.icon_path = path
            data = _icon_pixels(path, self.owner.icon_size)
            self.image = tk.PhotoImage(master=self, data=data, format="PPM") if data else None
        self.icon.configure(image=self.image or "", text=name[:1].upper(),
                            width=self.owner.icon_size if self.image else 2)
        self.name.configure(text=name)
        self.status.configure(text=self.status_text, fg=color)
        self.toggle.configure(bg=bg, highlightbackground=bg, cursor="hand2" if available else "arrow")
        self.toggle.itemconfigure(self.track, fill=(BLUE if enabled else "#93a5b9") if available else "#b1c3d5")
        x = 30 if enabled else 11
        self.toggle.coords(self.thumb, x - 7, 4, x + 7, 18)
        self.launch.configure(state="normal" if available and enabled else "disabled")
        self.more.configure(state="normal" if available else "disabled")
        self.rules.configure(state="normal" if available else "disabled")


class AppList(ttk.Frame):
    def __init__(self, parent, on_select, on_toggle, on_launch, on_edit, on_remove, on_rules=None):
        super().__init__(parent)
        self.on_select, self.on_toggle, self.on_launch = on_select, on_toggle, on_launch
        self.on_edit, self.on_remove = on_edit, on_remove
        self.on_rules = on_rules
        self.rows = {}
        self.order = ()
        self.selected = None
        self.node_font = font.nametofont("TkDefaultFont", root=self)
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)
        ttk.Style(self).configure("AppRow.TButton", padding=(4, 2))
        line_height = font.Font(root=self, font=("Microsoft YaHei UI", 10)).metrics("linespace")
        self.icon_size = max(18, line_height)
        self.row_height = max(34, line_height + 15)
        self.header = header = tk.Frame(self, bg="#eff6ff")
        _columns(header)
        header.grid(row=0, column=0, sticky="ew")
        for i, caption in enumerate(_HEADINGS):
            align = "center" if i == 3 else "w"
            tk.Label(header, text=caption, anchor=align, width=1, bg="#eff6ff", fg=INK,
                     font=("Microsoft YaHei UI", 9, "bold")).grid(
                         row=0, column=i, sticky="ew", pady=4, padx=7 if i == 0 else 3)
        self.canvas = tk.Canvas(self, borderwidth=0, highlightthickness=0, width=1,
                                height=(4 if on_rules else 5)*self.row_height, background=WHITE, yscrollincrement=self.row_height)
        self.canvas.grid(row=1, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        scroll.grid(row=1, column=1, sticky="ns")
        self.canvas.configure(yscrollcommand=scroll.set)
        self.body = tk.Frame(self.canvas, bg=WHITE)
        self.body.columnconfigure(0, weight=1)
        self.window = self.canvas.create_window((0, 0), window=self.body, anchor="nw")
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(self.window, width=e.width))
        self.body.bind("<Configure>", lambda e: self.canvas.configure(scrollregion=self.canvas.bbox(self.window)))
        self.canvas.bind("<MouseWheel>", self.wheel)

    def wheel(self, event):
        if self.body.winfo_height() > self.canvas.winfo_height() and event.delta:
            steps = max(1, abs(event.delta)//120)
            self.canvas.yview_scroll(-steps if event.delta > 0 else steps, "units")
        return "break"

    def reveal(self, row):
        if not self.canvas.winfo_ismapped():
            return
        top = self.canvas.canvasy(0)
        bottom = top + self.canvas.winfo_height()
        row_top, height = row.winfo_y(), self.row_height
        total = self.body.winfo_height()
        if row_top < top:
            self.canvas.yview_moveto(row_top / max(total, 1))
        elif row_top + height > bottom:
            self.canvas.yview_moveto((row_top + height - self.canvas.winfo_height()) / max(total, 1))

    def move(self, app_id, delta):
        if app_id in self.order:
            index = min(max(self.order.index(app_id) + delta, 0), len(self.order)-1)
            self.rows[self.order[index]].select()
        return "break"

    def render(self, apps, states, selected, available=True, pending_enable=None, observed=None):
        order = tuple(apps)
        for app_id in self.rows.keys() - apps.keys():
            self.rows.pop(app_id).destroy()
        for index, (app_id, app) in enumerate(apps.items()):
            if app_id not in self.rows:
                self.rows[app_id] = _AppRow(self, app_id)
            row = self.rows[app_id]
            if order != self.order:
                row.grid(row=index, column=0, sticky="ew")
            row.update_row(app, states.get(app_id, {}), app_id == selected, available,
                           app_id == pending_enable, (observed or {}).get(app_id))
        self.order = order
        if selected != self.selected and selected in self.rows:
            self.selected = selected
            self.after_idle(lambda: self.reveal(self.rows[selected]) if selected in self.rows else None)


_SCAN_PROGRAMS = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$programs = @{}
function Add-Program([string]$name, [string]$exe) {
    $exe = [Environment]::ExpandEnvironmentVariables($exe.Trim('"'))
    if ($exe -notmatch '^[a-z]:\\' -or $exe -notmatch '\.exe$' -or !$name) { return }
    if ($name -match 'uninstall|卸载' -or $exe -match '\\(unins[^\\]*|uninstall[^\\]*|update|setup)\.exe$') { return }
    if (!$programs.ContainsKey($exe) -and [IO.File]::Exists($exe)) {
        $programs[$exe] = @{name=$name; path=$exe}
    }
}
$shell = New-Object -ComObject WScript.Shell
foreach ($folder in @('Programs','CommonPrograms')) {
    $root = [Environment]::GetFolderPath($folder)
    if ($root -notmatch '^[a-z]:\\') { continue }
    Get-ChildItem -LiteralPath $root -Recurse -Filter '*.lnk' -File | ForEach-Object {
        $link = $shell.CreateShortcut($_.FullName)
        if ($link -and !$link.Arguments) { Add-Program $_.BaseName $link.TargetPath }
    }
}
foreach ($key in @('HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths',
                   'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths',
                   'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths')) {
    Get-ChildItem -LiteralPath $key | ForEach-Object {
        Add-Program ([IO.Path]::GetFileNameWithoutExtension($_.PSChildName)) ($_.GetValue(''))
    }
}
ConvertTo-Json -InputObject @($programs.Values) -Compress
"""


class _ProgramScan:
    """Only read launchable .exe targets. Stop our own discovery process on dialog close."""
    def __init__(self):
        self.results = Queue()
        self.lock = threading.Lock()
        self.closed = False
        self.process = None
        threading.Thread(target=self._run, name="app-discovery", daemon=True).start()

    def _run(self):
        programs = []
        try:
            powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
            encoded = base64.b64encode(_SCAN_PROGRAMS.encode("utf-16-le")).decode("ascii")
            with self.lock:
                if self.closed:
                    return
                self.process = subprocess.Popen(
                    [str(powershell), "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    creationflags=subprocess.CREATE_NO_WINDOW)
            with self.process as proc:
                try:
                    output, _ = proc.communicate(timeout=12)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()
                    return
                if proc.returncode == 0:
                    rows = json.loads(output.decode("utf-8-sig"))
                    programs = sorted(((row["name"], row["path"]) for row in rows),
                                      key=lambda item: (item[0].casefold(), item[1].casefold()))
        except (ValueError, TypeError, KeyError, OSError, AttributeError):
            pass
        finally:
            with self.lock:
                self.process = None
            self.results.put(programs)

    def close(self):
        with self.lock:
            self.closed = True
            if self.process and self.process.poll() is None:
                try:
                    self.process.kill()
                except OSError:
                    pass


class AppEditor(tk.Toplevel):
    def __init__(self, parent, app, on_save):
        super().__init__(parent)
        self.withdraw()
        self.title("编辑应用" if app else "添加应用")
        self.iconbitmap(str(ICON_PATH))
        self.transient(parent)
        self.resizable(True, False)
        self.configure(background=WHITE)
        self.columnconfigure(0, weight=1)
        self.on_save = on_save
        self.pending = False
        self.programs = []
        app = app or {}
        self.name = tk.StringVar(self, app.get("name", ""))
        self.path = tk.StringVar(self, app.get("path", ""))
        self.suggested_name = ""
        self.mode = tk.StringVar(self, _MODES.get(app.get("launch_mode"), _MODES["env"]))
        self.hint = tk.StringVar(self)

        body = tk.Frame(self, bg=WHITE, padx=18, pady=15)
        body.grid(sticky="nsew")
        body.columnconfigure(0, weight=1)
        tk.Label(body, text=self.title(), bg=WHITE, fg=INK, anchor="w",
                 font=("Microsoft YaHei UI", 14, "bold")).grid(row=0, columnspan=2, sticky="ew")

        def label(text, row):
            tk.Label(body, text=text, bg=WHITE, fg=INK, anchor="w").grid(
                row=row, columnspan=2, sticky="ew", pady=(10, 3))

        label("从已安装程序选择", 1)
        self.installed = ttk.Combobox(body, state="disabled", width=48)
        self.installed.set("正在读取已安装程序…")
        self.installed.grid(row=2, columnspan=2, sticky="ew")
        self.installed.bind("<<ComboboxSelected>>", self.choose_installed)
        label("程序路径", 3)
        self.path_entry = ttk.Entry(body, textvariable=self.path)
        self.path_entry.grid(row=4, column=0, sticky="ew")
        self.browse_button = ttk.Button(body, text="浏览 .exe…", command=self.browse)
        self.browse_button.grid(row=4, column=1, sticky="e", padx=(8, 0))
        label("应用名称", 5)
        self.name_entry = ttk.Entry(body, textvariable=self.name)
        self.name_entry.grid(row=6, columnspan=2, sticky="ew")
        label("启动方式", 7)
        self.mode_entry = ttk.Combobox(body, values=tuple(_MODES.values()), textvariable=self.mode,
                                       state="readonly")
        self.mode_entry.grid(row=8, columnspan=2, sticky="ew")
        tk.Label(body, text="子进程可继承代理环境变量；实际流量取决于程序是否支持代理。",
                 bg=WHITE, fg=MUTED, anchor="w", wraplength=380, justify="left").grid(
                     row=9, columnspan=2, sticky="ew", pady=(5, 0))
        self.hint_label = tk.Label(body, textvariable=self.hint, bg=WHITE, fg="#a23a21",
                                   anchor="w", justify="left", wraplength=380)
        self.hint_label.grid(row=10, columnspan=2, sticky="ew", pady=(5, 0))
        buttons = tk.Frame(body, bg=WHITE)
        buttons.grid(row=11, columnspan=2, sticky="e", pady=(6, 0))
        self.cancel_button = ttk.Button(buttons, text="取消", command=self.close)
        self.cancel_button.pack(side="left", padx=(0, 8))
        self.save_button = ttk.Button(buttons, text="保存" if app else "添加", command=self.submit)
        self.save_button.pack(side="left")
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.bind("<Escape>", lambda event: self.close())
        self.bind("<Return>", lambda event: self.submit() if event.widget in (
            self.path_entry, self.name_entry) else None)
        self.scan = _ProgramScan()
        self.timer = self.after(100, self.read_scan)
        self.deiconify()
        self.update_idletasks()
        self.tk.call("tk::PlaceWindow", self._w, "widget", parent._w)
        self.grab_set()
        self.path_entry.focus_set()

    def read_scan(self):
        self.timer = None
        try:
            self.programs = self.scan.results.get_nowait()
        except Empty:
            self.timer = self.after(150, self.read_scan)
            return
        if self.programs:
            names = [name for name, _ in self.programs]
            counts = Counter(name.casefold() for name in names)
            labels = [name if counts[name.casefold()] == 1 else f"{name}（{path}）"
                      for name, path in self.programs]
            self.installed.configure(values=labels, state="disabled" if self.pending else "readonly")
            self.installed.set("选择程序…")
        else:
            self.installed.set("未找到可选程序，请浏览 .exe")

    def set_program(self, path, suggested):
        self.path.set(path)
        if not self.name.get().strip() or self.name.get() == self.suggested_name:
            self.name.set(suggested)
        self.suggested_name = suggested
        self.hint.set("")

    def choose_installed(self, event=None):
        index = self.installed.current()
        if 0 <= index < len(self.programs):
            name, path = self.programs[index]
            self.set_program(path, name)

    def browse(self):
        path = filedialog.askopenfilename(parent=self, title="选择应用的可执行文件",
                                          filetypes=(("Windows 可执行程序", "*.exe"),))
        if path:
            self.set_program(os.path.normpath(path), Path(path).stem)

    def set_pending(self, pending):
        self.pending = pending
        state = "disabled" if pending else "normal"
        for widget in (self.name_entry, self.path_entry, self.browse_button, self.cancel_button, self.save_button):
            widget.configure(state=state)
        self.mode_entry.configure(state="disabled" if pending else "readonly")
        self.installed.configure(state="readonly" if self.programs and not pending else "disabled")

    def submit(self):
        if self.pending:
            return
        path = self.path.get().strip().strip('"')
        name = self.name.get().strip() or Path(path).stem
        if not name or not path or Path(path).suffix.lower() != ".exe":
            self.hint.set("请选择 Windows .exe 文件并填写应用名称。")
            return
        self.name.set(name)
        mode = next(key for key, label in _MODES.items() if label == self.mode.get())
        self.hint.set("")
        self.set_pending(True)
        try:
            self.on_save(name, path, mode)
        except (OSError, ValueError) as error:
            self.failed(str(error))

    def close(self):
        if not self.pending:
            self.destroy()

    def saved(self):
        self.destroy()

    def failed(self, message):
        self.set_pending(False)
        self.hint.set(message)

    def destroy(self):
        if getattr(self, "timer", None) is not None:
            self.after_cancel(self.timer)
            self.timer = None
        if getattr(self, "scan", None):
            self.scan.close()
        super().destroy()
