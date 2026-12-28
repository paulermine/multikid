"""Name plus executable SHA-256 policy, including renamed executable detection."""
import hashlib
import os
from pathlib import Path
import sys
import threading

GROUP_LABELS = {'study': 'Học tập', 'games': 'Trò chơi', 'general': 'Chung'}


def executable_hash(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as source:
        for block in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def match_app(name, digest, rules, blocked_groups=None):
    """A blocked hash remains blocked after rename. Allow rules require both factors."""
    name, digest = name.casefold(), digest.casefold()
    exhausted = set(blocked_groups or ())
    for rule in rules:
        expected_name = str(rule.get('name', '')).casefold()
        expected_hash = str(rule.get('sha256', '')).casefold()
        if rule.get('action') == 'block' and expected_hash and digest == expected_hash:
            return rule
        if rule.get('action') == 'block' and name == expected_name and not expected_hash:
            return rule
        group = rule.get('group', 'general')
        if group in exhausted and ((expected_hash and digest == expected_hash) or (not expected_hash and name == expected_name)):
            label = GROUP_LABELS.get(group, group)
            return {'name': name, 'action': 'block',
                    'reason': f'Đã hết ngân sách thời gian hôm nay cho nhóm {label}.'}
    allows = [r for r in rules if r.get('action') == 'allow']
    if allows and not any(name == str(r.get('name', '')).casefold() and digest == str(r.get('sha256', '')).casefold() for r in allows):
        return {'name': name, 'action': 'block', 'reason': 'Ứng dụng không nằm trong danh sách được phép.'}
    return None


def protected_executable(path, *, interpreter=None, windows_directory=None):
    """Protect actual system/agent paths, never a user-supplied executable name."""
    candidate = str(Path(path).resolve()).casefold()
    python = Path(interpreter or sys.executable).resolve()
    root = Path(__file__).resolve().parent.parent
    protected = {str(p).casefold() for p in [python, python.with_name('pythonw.exe'),
                 root / '.venv' / 'Scripts' / 'python.exe', root / '.venv' / 'Scripts' / 'pythonw.exe',
                 root / '.venv' / 'Scripts' / 'pythonservice.exe', root / '.venv' / 'pythonservice.exe']}
    windows = Path(windows_directory or os.getenv('WINDIR', r'C:\Windows')).resolve()
    protected.add(str(windows / 'explorer.exe').casefold())
    for name in ('winlogon.exe', 'dwm.exe', 'csrss.exe', 'smss.exe', 'services.exe', 'lsass.exe',
                 'svchost.exe', 'wininit.exe', 'sihost.exe', 'ctfmon.exe', 'taskhostw.exe'):
        protected.add(str(windows / 'System32' / name).casefold())
    return candidate in protected


class AppController:
    def __init__(self, explain, event, active=lambda: True):
        self.explain, self.event, self.active = explain, event, active
        self.hash_cache = {}
        self.pid_hashes = {}
        self._lock = threading.Lock()
        self.seen = set()

    def hash_for_pid(self, pid):
        with self._lock:
            return self.pid_hashes.get(pid, '')

    def enforce(self, rules, foreground_pid=0, blocked_groups=None):
        if not rules:
            return
        import psutil
        exhausted = set(blocked_groups or ())
        has_allow = any(r.get('action') == 'allow' for r in rules)
        explicit_rules = [r for r in rules if r.get('action') == 'block' or r.get('group', 'general') in exhausted]
        # Enforce allow-list on the foreground window only so OS/service processes
        # are not killed, while explicit block rules and exhausted budgets apply broadly.
        for process in psutil.process_iter(['pid', 'name', 'exe', 'create_time']):
            if not self.active():
                return
            info = process.info
            if not info['exe'] or info['pid'] <= 4 or info['pid'] == os.getpid():
                continue
            if has_allow and info['pid'] != foreground_pid and not explicit_rules:
                continue
            try:
                path = Path(info['exe'])
                # Never terminate Windows components or this agent's interpreter.
                if protected_executable(path):
                    continue
                stat = path.stat()
                cache_key = (str(path).casefold(), stat.st_mtime_ns, stat.st_ctime_ns, stat.st_ino, stat.st_size)
                digest = self.hash_cache.get(cache_key)
                if digest is None:
                    digest = executable_hash(path)
                    if len(self.hash_cache) > 512:
                        self.hash_cache.clear()
                    self.hash_cache[cache_key] = digest
                with self._lock:
                    if len(self.pid_hashes) > 512:
                        self.pid_hashes.clear()
                    self.pid_hashes[info['pid']] = digest
                active_rules = rules if info['pid'] == foreground_pid else explicit_rules
                matched = match_app(info['name'] or path.name, digest, active_rules, blocked_groups=exhausted)
                if not matched:
                    continue
                reason = matched.get('reason') or 'Ứng dụng này bị chặn theo thỏa thuận sử dụng máy tính của gia đình.'
                if not self.active():
                    return
                # Tell the visible UI before termination. Never silent block.
                self.explain(reason, path.name)
                process.terminate()
                identity = (info['pid'], info['create_time'])
                if identity not in self.seen:
                    if len(self.seen) > 1024:
                        self.seen.clear()
                    self.seen.add(identity)
                    self.event('blocked_app', path.name, 0)
            except (OSError, psutil.AccessDenied, psutil.NoSuchProcess):
                continue
