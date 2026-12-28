"""pywin32 LocalSystem service; install with agent/install.ps1 from project root."""
import os
from pathlib import Path
import sys
import threading

# pythonservice.exe loads this file by absolute module path; package imports
# need the administrator-controlled project root on its import path.
ROOT = str(Path(__file__).resolve().parent.parent)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

if os.name == 'nt':
    import win32service
    import win32serviceutil
    import servicemanager

    class MultiKidService(win32serviceutil.ServiceFramework):
        _svc_name_ = 'MultiKidAgent'
        _svc_display_name_ = 'MultiKid Visible Family Companion'
        _svc_description_ = 'Applies parent policy only while the visible child companion is running.'
        # A pywin32 host placed directly in the venv root makes CPython treat
        # the parent project folder as sys.prefix. Keep it in Scripts so the
        # service host discovers the same venv as .venv\Scripts\python.exe.
        _exe_name_ = str(Path(sys.prefix) / 'Scripts' / 'pythonservice.exe')

        def __init__(self, args):
            super().__init__(args)
            self.stopping = threading.Event()

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            self.stopping.set()

        def SvcDoRun(self):
            from agent.main import default_state_dir, serve
            servicemanager.LogInfoMsg('MultiKid service started; waiting for visible child UI')
            serve(default_state_dir(), self.stopping)

    if __name__ == '__main__':
        win32serviceutil.HandleCommandLine(MultiKidService)
else:
    if __name__ == '__main__':
        raise SystemExit('Windows service installation requires Windows')
