"""Visible Windows system-tray indicator for transparent child companion status."""
import os
import threading

WM_TRAY = 0x0400 + 20
ID_OPEN = 1001
ID_EXIT = 1002


def format_tooltip(remaining_sec=None, connected=False):
    """Build a bounded <=127-character Windows tray tooltip."""
    status = 'Đã kết nối' if connected else 'Ngoại tuyến'
    if remaining_sec is None:
        text = f'MultiKid · Minh bạch ({status})'
    else:
        minutes = round(max(0.0, float(remaining_sec)) / 60.0, 1)
        text = f'MultiKid · Còn {minutes} phút ({status})'
    return text[:127]


class TrayIcon:
    """System-tray icon; fails closed if the OS refuses to display an icon."""

    def __init__(self, on_open=None, on_exit=None):
        self.on_open = on_open or (lambda: None)
        self.on_exit = on_exit or (lambda: None)
        self.hwnd = None
        self.hicon = None
        self.thread = None
        self._ready = threading.Event()
        self._error = None
        self._tooltip = format_tooltip()
        self._last_tip_at = 0.0
        self._lock = threading.Lock()
        self._taskbar_msg = None

    def start(self):
        if os.name != 'nt':
            raise RuntimeError('System tray requires Windows')
        self._ready.clear()
        self._error = None
        self.thread = threading.Thread(target=self._run, daemon=True, name='tray-ui')
        self.thread.start()
        if not self._ready.wait(timeout=5):
            raise RuntimeError('Timed out creating system tray icon')
        if self._error is not None:
            raise RuntimeError('Cannot display visible system tray icon') from self._error

    def _run(self):
        import win32con
        import win32gui

        self._taskbar_msg = win32gui.RegisterWindowMessage('TaskbarCreated')
        wc = win32gui.WNDCLASS()
        wc.hInstance = win32gui.GetModuleHandle(None)
        wc.lpszClassName = f'MultiKidTray_{os.getpid()}'
        wc.lpfnWndProc = self._wndproc
        atom = None
        try:
            atom = win32gui.RegisterClass(wc)
            self.hwnd = win32gui.CreateWindow(
                atom, 'MultiKid Tray', 0, 0, 0, 0, 0, 0, 0, wc.hInstance, None
            )
            self.hicon = win32gui.LoadIcon(0, win32con.IDI_INFORMATION)
            win32gui.Shell_NotifyIcon(
                win32gui.NIM_ADD,
                (self.hwnd, 1, win32gui.NIF_ICON | win32gui.NIF_MESSAGE | win32gui.NIF_TIP,
                 WM_TRAY, self.hicon, self._tooltip),
            )
            self._ready.set()
            win32gui.PumpMessages()
        except Exception as exc:
            self._error = exc
            self._ready.set()
        finally:
            self._cleanup_nid()
            if atom:
                try:
                    win32gui.UnregisterClass(wc.lpszClassName, wc.hInstance)
                except Exception:
                    pass

    def _cleanup_nid(self):
        if os.name != 'nt' or not self.hwnd:
            return
        import win32gui
        try:
            win32gui.Shell_NotifyIcon(win32gui.NIM_DELETE, (self.hwnd, 1))
        except Exception:
            pass
        self.hwnd = None

    def _wndproc(self, hwnd, msg, wparam, lparam):
        import win32con
        import win32gui
        if self._taskbar_msg and msg == self._taskbar_msg:
            try:
                win32gui.Shell_NotifyIcon(
                    win32gui.NIM_ADD,
                    (hwnd, 1, win32gui.NIF_ICON | win32gui.NIF_MESSAGE | win32gui.NIF_TIP,
                     WM_TRAY, self.hicon, self._tooltip),
                )
            except Exception:
                self.on_exit()
            return 0
        if msg == WM_TRAY:
            if lparam in (win32con.WM_LBUTTONDBLCLK, win32con.WM_LBUTTONUP):
                self.on_open()
            elif lparam == win32con.WM_RBUTTONUP:
                self._show_menu(hwnd)
            return 0
        if msg == win32con.WM_COMMAND:
            cmd = win32gui.LOWORD(wparam)
            if cmd == ID_OPEN:
                self.on_open()
            elif cmd == ID_EXIT:
                self.on_exit()
            return 0
        if msg == win32con.WM_DESTROY:
            self._cleanup_nid()
            win32gui.PostQuitMessage(0)
            return 0
        return win32gui.DefWindowProc(hwnd, msg, wparam, lparam)

    def _show_menu(self, hwnd):
        import win32con
        import win32gui
        menu = win32gui.CreatePopupMenu()
        win32gui.AppendMenu(menu, win32con.MF_STRING, ID_OPEN, 'Mở cửa sổ đồng hành')
        win32gui.AppendMenu(menu, win32con.MF_STRING, ID_EXIT, 'Thoát đồng hành (dừng bảo vệ)')
        pos = win32gui.GetCursorPos()
        win32gui.SetForegroundWindow(hwnd)
        win32gui.TrackPopupMenu(
            menu, win32con.TPM_LEFTALIGN | win32con.TPM_BOTTOMALIGN,
            pos[0], pos[1], 0, hwnd, None
        )
        win32gui.PostMessage(hwnd, win32con.WM_NULL, 0, 0)

    def update(self, remaining_sec=None, connected=False):
        if os.name != 'nt' or not self.hwnd:
            return
        import time
        import win32gui
        tip = format_tooltip(remaining_sec, connected)
        with self._lock:
            now = time.monotonic()
            if tip == self._tooltip or now - self._last_tip_at < 2.0:
                return
            self._tooltip = tip
            self._last_tip_at = now
        try:
            win32gui.Shell_NotifyIcon(
                win32gui.NIM_MODIFY,
                (self.hwnd, 1, win32gui.NIF_TIP, WM_TRAY, self.hicon, tip),
            )
        except Exception:
            pass

    def notify(self, title, message):
        if os.name != 'nt' or not self.hwnd:
            return
        import win32gui
        try:
            win32gui.Shell_NotifyIcon(
                win32gui.NIM_MODIFY,
                (self.hwnd, 1, win32gui.NIF_INFO, WM_TRAY, self.hicon, self._tooltip,
                 str(message)[:255], 5000, str(title)[:63], win32gui.NIIF_INFO),
            )
        except Exception:
            pass

    def stop(self):
        if os.name != 'nt' or not self.hwnd:
            return
        import win32con
        import win32gui
        try:
            win32gui.PostMessage(self.hwnd, win32con.WM_CLOSE, 0, 0)
        except Exception:
            self._cleanup_nid()
        if self.thread:
            self.thread.join(timeout=2)
