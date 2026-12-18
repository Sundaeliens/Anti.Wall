"""Windows notification-area integration, owned by the Tk event-loop thread."""

from collections import deque
import ctypes as ct
from ctypes import wintypes as w
from antigravity_brand import ICON_PATH


WINDOW_CLASS = "AntigravityNodePicker.TrayWindow.v1"
TASKBAR_APP_ID = "LocalTools.ClientNodePicker"
WM_TRAY = 0x8000 + 41
WM_RESTORE = 0x8000 + 42
ICON_ID = 1
WNDPROC = ct.WINFUNCTYPE(ct.c_ssize_t, w.HWND, w.UINT, w.WPARAM, w.LPARAM)


class _WindowClass(ct.Structure):
    _fields_ = [
        ("style", w.UINT), ("proc", WNDPROC), ("class_extra", ct.c_int),
        ("window_extra", ct.c_int), ("instance", w.HINSTANCE), ("icon", w.HICON),
        ("cursor", w.HANDLE), ("background", w.HBRUSH), ("menu", w.LPCWSTR),
        ("name", w.LPCWSTR),
    ]


class _NotifyIcon(ct.Structure):
    _fields_ = [
        ("size", w.DWORD), ("hwnd", w.HWND), ("id", w.UINT), ("flags", w.UINT),
        ("callback", w.UINT), ("icon", w.HICON), ("tip", w.WCHAR * 128),
        ("state", w.DWORD), ("state_mask", w.DWORD), ("info", w.WCHAR * 256),
        ("version", w.UINT), ("info_title", w.WCHAR * 64), ("info_flags", w.DWORD),
        ("guid", w.BYTE * 16), ("balloon_icon", w.HICON),
    ]


def _api(dll, name, result, *args):
    fn = getattr(dll, name)
    fn.argtypes = args
    fn.restype = result
    return fn


_user = ct.WinDLL("user32", use_last_error=True)
_shell = ct.WinDLL("shell32", use_last_error=True)
_kernel = ct.WinDLL("kernel32", use_last_error=True)
_set_app_id = _api(_shell, "SetCurrentProcessExplicitAppUserModelID", ct.c_long, w.LPCWSTR)
_module = _api(_kernel, "GetModuleHandleW", w.HMODULE, w.LPCWSTR)
_register = _api(_user, "RegisterClassW", w.WORD, ct.POINTER(_WindowClass))
_unregister = _api(_user, "UnregisterClassW", w.BOOL, w.LPCWSTR, w.HINSTANCE)
_register_message = _api(_user, "RegisterWindowMessageW", w.UINT, w.LPCWSTR)
_create = _api(_user, "CreateWindowExW", w.HWND, w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD,
               ct.c_int, ct.c_int, ct.c_int, ct.c_int, w.HWND, w.HMENU, w.HINSTANCE, w.LPVOID)
_destroy = _api(_user, "DestroyWindow", w.BOOL, w.HWND)
_default = _api(_user, "DefWindowProcW", ct.c_ssize_t, w.HWND, w.UINT, w.WPARAM, w.LPARAM)
_find = _api(_user, "FindWindowW", w.HWND, w.LPCWSTR, w.LPCWSTR)
_post = _api(_user, "PostMessageW", w.BOOL, w.HWND, w.UINT, w.WPARAM, w.LPARAM)
_metric = _api(_user, "GetSystemMetrics", ct.c_int, ct.c_int)
_load_image = _api(_user, "LoadImageW", w.HANDLE, w.HINSTANCE, w.LPCWSTR, w.UINT,
                   ct.c_int, ct.c_int, w.UINT)
_destroy_icon = _api(_user, "DestroyIcon", w.BOOL, w.HICON)
_notify = _api(_shell, "Shell_NotifyIconW", w.BOOL, w.DWORD, ct.POINTER(_NotifyIcon))
_cursor = _api(_user, "GetCursorPos", w.BOOL, ct.POINTER(w.POINT))
_menu = _api(_user, "CreatePopupMenu", w.HMENU)
_append = _api(_user, "AppendMenuW", w.BOOL, w.HMENU, w.UINT, ct.c_size_t, w.LPCWSTR)
_track = _api(_user, "TrackPopupMenu", w.UINT, w.HMENU, w.UINT, ct.c_int, ct.c_int,
              ct.c_int, w.HWND, ct.POINTER(w.RECT))
_destroy_menu = _api(_user, "DestroyMenu", w.BOOL, w.HMENU)
_foreground = _api(_user, "SetForegroundWindow", w.BOOL, w.HWND)
_window_pid = _api(_user, "GetWindowThreadProcessId", w.DWORD, w.HWND, ct.POINTER(w.DWORD))
_allow_foreground = _api(_user, "AllowSetForegroundWindow", w.BOOL, w.DWORD)


def set_taskbar_identity():
    # Set the same application ID before creating windows in every release.
    _set_app_id(TASKBAR_APP_ID)


def restore_existing():
    """A second launch can reveal the first instance even while Tk is withdrawn."""
    hwnd = _find(WINDOW_CLASS, None)
    if not hwnd:
        return False
    pid = w.DWORD()
    if _window_pid(hwnd, ct.byref(pid)):
        _allow_foreground(pid)
    return bool(_post(hwnd, WM_RESTORE, 0, 0))


class TrayIcon:
    def __init__(self, root, title, on_restore, on_exit):
        self.root = root
        self.on_restore = on_restore
        self.on_exit = on_exit
        self.hwnd = None
        self._added = False
        self._version4 = False
        self._retry = None
        self._pending = deque()
        self._pump = None
        self._taskbar_created = _register_message("TaskbarCreated")
        if not self._taskbar_created:
            raise ct.WinError(ct.get_last_error())

        # A hidden top-level window receives Explorer's TaskbarCreated broadcast.
        # Tk dispatches its messages on the same thread as the picker.
        self._proc = WNDPROC(self._window_proc)
        self._instance = _module(None)
        wc = _WindowClass(proc=self._proc, instance=self._instance, name=WINDOW_CLASS)
        if not _register(ct.byref(wc)):
            raise ct.WinError(ct.get_last_error())
        self.hwnd = _create(0x80, WINDOW_CLASS, "", 0, 0, 0, 0, 0, None, None, self._instance, None)
        if not self.hwnd:
            error = ct.get_last_error()
            _unregister(WINDOW_CLASS, self._instance)
            raise ct.WinError(error)

        # The tray is created while Tk is withdrawn, before its window icon is available.
        self._icon = _load_image(None, str(ICON_PATH), 1, _metric(49), _metric(50), 0x10)
        if not self._icon:
            error = ct.get_last_error()
            _destroy(self.hwnd)
            _unregister(WINDOW_CLASS, self._instance)
            raise ct.WinError(error)
        self._data = _NotifyIcon(size=ct.sizeof(_NotifyIcon), hwnd=self.hwnd, id=ICON_ID,
                                 flags=0x01 | 0x02 | 0x04 | 0x80, callback=WM_TRAY,
                                 icon=self._icon, tip=title[:127], version=4)
        self.ensure_visible()
        self._pump = self.root.after(80, self._dispatch)

    def ensure_visible(self):
        if not self.hwnd:
            return False
        data = ct.byref(self._data)
        if self._added and _notify(1, data):  # NIM_MODIFY verifies it still exists.
            return True
        self._added = bool(_notify(0, data))  # NIM_ADD
        self._version4 = self._added and bool(_notify(4, data))  # NIM_SETVERSION
        return self._added

    def warn(self, title, message):
        if not self.ensure_visible():
            return False
        # Send NIF_INFO separately, so restoring the tray icon cannot replay it.
        data = _NotifyIcon(size=ct.sizeof(_NotifyIcon), hwnd=self.hwnd, id=ICON_ID,
                           flags=0x10, info_title=title[:63], info=message[:255], info_flags=2)
        return bool(_notify(1, ct.byref(data)))

    def _readd(self, attempt=0):
        self._retry = None
        if not self.hwnd or self.ensure_visible():
            return
        if attempt < 5:
            self._retry = self.root.after(500, self._readd, attempt + 1)
        elif self.root.state() == "withdrawn":
            self.on_restore()

    def _window_proc(self, hwnd, message, wparam, lparam):
        # Tk may be inside Tcl_DoOneEvent with its interpreter lock released.
        # Re-entering Tk here (even for after_idle) can crash the interpreter.
        if message == self._taskbar_created and self.hwnd:
            self._enqueue("readd")
            return 0
        if message == WM_RESTORE:
            self._enqueue("restore")
            return 0
        if message == WM_TRAY:
            event = lparam & 0xffff
            # NIN_SELECT/NIN_KEYSELECT also support keyboard activation.
            if event in (0x0202, 0x0400, 0x0401, 0x0405):  # Includes NIN_BALLOONUSERCLICK.
                self._enqueue("restore")
            elif event == (0x007B if self._version4 else 0x0205):
                self._enqueue("menu", wparam)
            return 0
        return _default(hwnd, message, wparam, lparam)

    def _enqueue(self, event, value=0):
        item = (event, value)
        if not self._pending or self._pending[-1] != item:
            self._pending.append(item)

    def _dispatch(self):
        self._pump = None
        # Schedule before calling application callbacks, which may destroy Tk.
        self._pump = self.root.after(80, self._dispatch)
        while self.hwnd and self._pending:
            event, value = self._pending.popleft()
            if event == "restore":
                self.on_restore()
            elif event == "menu":
                self._popup(value)
            elif self._retry is None:
                self._readd()

    def _popup(self, anchor):
        menu = _menu()
        if not menu:
            return
        try:
            if not _append(menu, 0, 1, "显示窗口") or not _append(menu, 0, 2, "退出选择器"):
                return
            point = w.POINT()
            if self._version4 and (anchor & 0xffffffff) != 0xffffffff:
                point.x, point.y = ct.c_short(anchor).value, ct.c_short(anchor >> 16).value
            else:
                _cursor(ct.byref(point))
            _foreground(self.hwnd)
            command = _track(menu, 0x100 | 0x80 | 0x02, point.x, point.y, 0, self.hwnd, None)
            _post(self.hwnd, 0, 0, 0)  # Complete the notification-area popup interaction.
            if command == 1:
                self.on_restore()
            elif command == 2:
                self.on_exit()
            else:
                _notify(3, ct.byref(self._data))  # NIM_SETFOCUS when dismissed.
        finally:
            _destroy_menu(menu)

    def close(self):
        if not self.hwnd:
            return
        if self._pump is not None:
            self.root.after_cancel(self._pump)
            self._pump = None
        if self._retry is not None:
            self.root.after_cancel(self._retry)
            self._retry = None
        _notify(2, ct.byref(self._data))  # NIM_DELETE
        _destroy_icon(self._icon)
        hwnd, self.hwnd = self.hwnd, None
        _destroy(hwnd)
        _unregister(WINDOW_CLASS, self._instance)
        self._added = False
