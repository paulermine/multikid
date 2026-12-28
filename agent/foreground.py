"""User-session foreground process and idle/lock status. No browser URL inspection."""
import ctypes
import os
from ctypes import wintypes


def sample_user_session():
    if os.name != 'nt':
        raise RuntimeError('Foreground sampling requires an interactive Windows session')
    import win32gui
    import win32process
    import psutil

    class LASTINPUTINFO(ctypes.Structure):
        _fields_ = [('cbSize', wintypes.UINT), ('dwTime', wintypes.DWORD)]

    info = LASTINPUTINFO()
    info.cbSize = ctypes.sizeof(info)
    if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(info)):
        raise ctypes.WinError()
    # DWORD wraparound is defined modulo 2^32 (~49.7 days).
    idle_sec = ((ctypes.windll.kernel32.GetTickCount() - info.dwTime) & 0xffffffff) / 1000
    # HANDLE is pointer-sized on x64. ctypes' implicit int return truncates it.
    user32 = ctypes.windll.user32
    user32.OpenInputDesktop.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    user32.OpenInputDesktop.restype = wintypes.HANDLE
    user32.CloseDesktop.argtypes = [wintypes.HANDLE]
    user32.CloseDesktop.restype = wintypes.BOOL
    desktop = user32.OpenInputDesktop(0, False, 0x0100)
    locked = not desktop
    if desktop:
        user32.CloseDesktop(desktop)
    hwnd = win32gui.GetForegroundWindow()
    app = ''
    pid = 0
    if hwnd and not locked:
        _, pid = win32process.GetWindowThreadProcessId(hwnd)
        try:
            app = psutil.Process(pid).name()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    return {'app': app, 'pid': pid, 'idle_sec': idle_sec, 'locked': locked}


def lock_session():
    """LocalSystem disconnects the interactive session, which locks its desktop."""
    if os.name != 'nt':
        return False
    import win32ts
    sessions = win32ts.WTSEnumerateSessions(None, 1, 0)
    locked = False
    for session in sessions:
        if session['State'] == win32ts.WTSActive and session['SessionId'] != 0:
            win32ts.WTSDisconnectSession(None, session['SessionId'], False)
            locked = True
    return locked
