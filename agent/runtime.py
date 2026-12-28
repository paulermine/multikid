"""Service runtime coordinating visible-session consent, policy, enforcement and sync."""
from collections import deque
from datetime import timezone
import logging
import math
import subprocess
from pathlib import Path
import threading
import time

from .apps import AppController
from .dns_adapter import DNSAdapter
from .dns_proxy import DNSProxy, default_upstream
from .foreground import lock_session
from .matcher import registrable_domain
from .policy import ScreenTime, verify_policy
from .transport import APIError
from .ws import WSClient

LOG = logging.getLogger(__name__)
EVENT_TYPES = {'app_start', 'app_stop', 'domain_query', 'blocked_app', 'blocked_domain',
               'quota_warning', 'locked', 'unlock_request', 'override_granted'}
STATUS_ALIASES = {'eat': 'eating', 'sleep': 'sleeping', 'play': 'playing', 'study': 'studying', 'out': 'outside'}


class Runtime:
    def __init__(self, store, transport, *, dns_port=53, dns_upstream=None, dns_upstream_port=53):
        self.store, self.transport = store, transport
        self.credentials = store.get('credentials')
        if not self.credentials:
            raise RuntimeError('Enroll the agent first')
        self.transport.access_token = self.credentials['access_token']
        self.counter = ScreenTime(store.get('usage'))
        self.policy = None
        cached = store.get('signed_policy')
        if cached:
            self.policy = verify_policy(cached, self.credentials['policy_key'], self.credentials['child_id'])
        self.lock = threading.RLock()
        self.refresh_lock = threading.Lock()
        self.enrolled = True
        self.stop_event = threading.Event()
        self.ui_last_seen = float('-inf')
        self.sample = {'app': '', 'pid': 0, 'idle_sec': 300, 'locked': True}
        self.ui_events = deque(maxlen=200)
        self.last_app, self.app_sec = '', 0.0
        self.last_lock_reason = None
        self.last_quota = None
        self.blocked_groups = []
        self.pending_clock_alert = False
        self.sharing = False
        self.last_domain_alert = {}
        self.ws = WSClient(transport, lambda: self.credentials, self.on_message,
                           on_auth_error=self.refresh_credentials)
        upstream = default_upstream(store.directory, dns_upstream)
        self.dns = DNSProxy(lambda: self.policy.get('restricted_sites', []) if self.policy else [], self.event,
                            upstream=upstream, upstream_port=dns_upstream_port, port=dns_port)
        self.apps = AppController(self.explain, self.event, lambda: self.sharing and not self.stop_event.is_set())
        self.dns_running = False
        self.adapter = DNSAdapter(store.directory)
        self.threads = []

    def emit(self, func, data, sender=-1):
        with self.lock:
            self.ui_events.append({'id': sender, 'func': func, 'data': data})

    def explain(self, reason, subject=''):
        self.emit('block_explanation', {'reason': reason, 'subject': subject})

    def event(self, kind, subject, duration=0):
        with self.lock:
            if (kind not in EVENT_TYPES or not self.sharing or not self.policy or
                    self.store.get('pending_purge')):
                return
            if kind in {'domain_query', 'blocked_domain'}:
                subject = registrable_domain(subject)
                if not subject:
                    return
                now = time.monotonic()
                key = (kind, subject)
                if now - self.last_domain_alert.get(key, -999) < 3:
                    return
                if len(self.last_domain_alert) > 512:
                    self.last_domain_alert.clear()
                self.last_domain_alert[key] = now
                if kind == 'blocked_domain':
                    self.explain('Trang web này bị chặn theo chính sách độ tuổi và thỏa thuận của gia đình.', subject)
                    self.ws.send('restricted_site_hit', {'domain': subject})
            else:
                subject = Path(str(subject)).name[:255]
            self.store.add_event({'ts': self.counter.datetime().astimezone(timezone.utc).isoformat(),
                                  'device_id': self.credentials['device_id'], 'child_id': self.credentials['child_id'],
                                  'type': kind, 'subject': subject, 'duration_sec': max(0, round(duration, 3)),
                                  'policy_id': self.policy['version']})

    def ui_tick(self, sample):
        """Only the visible local user window sends this authenticated heartbeat."""
        with self.lock:
            app = sample.get('app', '')
            if not isinstance(app, str) or len(app) > 255 or any(c in app for c in '/\\'):
                raise ValueError('Expected executable basename')
            idle = sample.get('idle_sec', 300)
            pid = sample.get('pid', 0)
            if not isinstance(idle, (int, float)) or not math.isfinite(idle) or idle < 0 or type(pid) is not int:
                raise ValueError('Invalid user session sample')
            self.sample = {'app': app, 'pid': pid, 'idle_sec': idle, 'locked': bool(sample.get('locked', True))}
            self.ui_last_seen = time.monotonic()
            events = list(self.ui_events)
            self.ui_events.clear()
            if self.last_quota:
                events.append({'id': -1, 'func': 'quota_state', 'data': self.last_quota})
            return {'kid_id': self.credentials['child_id'], 'connected': self.ws.connected,
                    'sharing': self.sharing, 'events': events}

    def start(self):
        # Recover original DNS after an earlier process crash, before any UI exists.
        try:
            self.adapter.restore()
        except (OSError, subprocess.SubprocessError):
            self.explain('Không khôi phục được DNS card mạng. Nhờ bố mẹ kiểm tra cấu hình mạng.')
        self.ws.start()
        self.threads = [threading.Thread(target=self._enforce, daemon=True, name='policy-enforcer'),
                        threading.Thread(target=self._apps_loop, daemon=True, name='app-controller'),
                        threading.Thread(target=self._sync_loop, daemon=True, name='heartbeat-60s')]
        for thread in self.threads:
            thread.start()

    def stop(self):
        self.stop_event.set()
        self.ws.stop()
        if self.dns_running:
            self._disable_dns()
        for thread in self.threads:
            thread.join(timeout=10)
        with self.lock:
            if self.last_app and self.app_sec:
                self.event('app_stop', self.last_app, self.app_sec)
            if self.enrolled:
                self.store.set('usage', self.counter.snapshot())

    def _disable_dns(self):
        try:
            self.adapter.restore()
        except (OSError, subprocess.SubprocessError):
            self.explain('Không khôi phục được DNS card mạng. Nhờ bố mẹ kiểm tra cấu hình mạng.')
        finally:
            # Never leave collection/filtering active after the user window closes.
            self.dns.stop()
            self.dns_running = False

    def _enforce(self):
        while not self.stop_event.is_set():
            try:
                with self.lock:
                    visible = time.monotonic() - self.ui_last_seen < 10
                    self.sharing = visible and self.policy is not None
                    if not self.sharing:
                        self.counter.last_mono, self.counter.last_wall = time.monotonic(), time.time()
                        if self.dns_running:
                            self._disable_dns()
                    else:
                        if not self.dns_running:
                            try:
                                self.dns.start()
                                self.dns_running = True
                                if not self.adapter.enable():
                                    self.explain('DNS proxy đang sẵn sàng. Nhờ bố mẹ chạy cài đặt với ConfigureDns để cấu hình bộ lọc trên card mạng.')
                            except (OSError, subprocess.SubprocessError):
                                # Startup or adapter changes may have succeeded only
                                # partially. Restore the saved resolver settings and
                                # close every listener before reporting failure.
                                self._disable_dns()
                                self.explain('Không bật được bộ lọc DNS. Nhờ bố mẹ kiểm tra quyền, cổng 53 và cấu hình mạng.')
                        app_hash = self.apps.hash_for_pid(self.sample.get('pid', 0))
                        state = self.counter.tick(self.policy, idle_sec=self.sample['idle_sec'], locked=self.sample['locked'],
                                                  app_name=self.sample['app'], app_hash=app_hash)
                        self.blocked_groups = state['blocked_groups']
                        self.last_quota = {'remaining_sec': state['remaining_sec'], 'quota_sec': state['quota_sec'],
                                           'used_sec': state['used_sec'] + getattr(self.counter, 'other_used', 0),
                                           'quiet_hours': self.policy.get('quiet_hours', {'start': '21:00', 'end': '07:00'}),
                                           'group_used': state['group_used'],
                                           'group_budgets': self.policy.get('app_group_budgets_min', {})}
                        if self.pending_clock_alert:
                            self.pending_clock_alert = False
                            self.event('quota_warning', 'clock_adjustment')
                            self.explain('Đồng hồ máy đã thay đổi; thời gian sử dụng vẫn được giữ nguyên.')
                        for warning in state['alerts']:
                            self.event('quota_warning', warning)
                            message = ('Máy sẽ khóa sau 60 giây. Em hãy lưu bài nhé.' if warning == 'grace_60' else
                                       ('Đồng hồ máy đã thay đổi; thời gian sử dụng vẫn được giữ nguyên.' if warning == 'clock_adjustment' else
                                        f"Em còn tối đa {int(warning.split('_')[1]) // 60} phút. Hãy chuẩn bị lưu bài nhé."))
                            self.explain(message)
                        if state['lock_reason']:
                            if self.last_lock_reason != state['lock_reason']:
                                self.event('locked', state['lock_reason'])
                                self.explain({'schedule': 'Đã đến giờ nghỉ theo lịch gia đình.',
                                              'quota_exhausted': 'Đã hết thời gian hôm nay và 60 giây lưu bài.',
                                              'parent_lock': 'Bố mẹ đã yêu cầu khóa máy.',
                                              'policy_expired': 'Chính sách đã hết hạn. Hãy nhờ bố mẹ kết nối máy chủ.'}[state['lock_reason']])
                            if not self.sample['locked']:
                                lock_session()
                        self.last_lock_reason = state['lock_reason']
                        app = self.sample['app']
                        if app != self.last_app or self.app_sec >= 30:
                            if self.last_app:
                                self.event('app_stop', self.last_app, self.app_sec)
                            if app:
                                self.event('app_start', app, 0)
                            self.last_app, self.app_sec = app, 0
                        self.app_sec += state['active_sec'] if app else 0
                        self.store.set('usage', self.counter.snapshot())
                if self.sharing:
                    if self.sample['app']:
                        self.ws.send('activity_update', {'app': self.sample['app'], 'domain': ''})
            except Exception as error:
                LOG.warning('Enforcement iteration failed (%s)', type(error).__name__)
            self.stop_event.wait(1)

    def _apps_loop(self):
        # Hashing an executable can be slow. It must never delay schedule/quota
        # checks, user-session sampling, UI responses or WebSocket commands.
        while not self.stop_event.is_set():
            with self.lock:
                enabled = self.sharing and self.policy is not None
                rules = self.policy.get('app_rules', []) if self.policy else []
                pid = self.sample.get('pid', 0)
                blocked_groups = list(self.blocked_groups)
            if enabled:
                try:
                    self.apps.enforce(rules, pid, blocked_groups=blocked_groups)
                except Exception as error:
                    LOG.warning('Application check failed (%s)', type(error).__name__)
            self.stop_event.wait(3)

    def refresh_credentials(self, expected_token=None):
        # WS auth errors and HTTP requests can hit token expiry together.
        # Only one worker rotates a refresh token; the next uses its result.
        with self.refresh_lock:
            if not self.enrolled:
                raise APIError(401, 'Device enrollment is no longer valid')
            if expected_token is None or self.transport.access_token == expected_token:
                try:
                    fresh = self.transport.request('POST', '/auth/refresh', {
                        'device_id': self.credentials['device_id'], 'refresh_token': self.credentials['refresh_token']}, authenticated=False)
                except APIError as refresh_error:
                    if refresh_error.status == 401:
                        self.invalidate_enrollment()
                    raise
                with self.lock:
                    self.credentials.update(fresh)
                    self.transport.access_token = fresh['access_token']
                    self.store.set('credentials', self.credentials)

    def request(self, method, path, data=None):
        token_before = self.transport.access_token
        try:
            return self.transport.request(method, path, data)
        except APIError as error:
            if error.status != 401:
                raise
            self.refresh_credentials(token_before)
            return self.transport.request(method, path, data)

    def invalidate_enrollment(self):
        with self.lock:
            self.enrolled = False
            self.sharing = False
            self.stop_event.set()
            self.ws.stop_event.set()
            self.ws.connected = False
            self.transport.access_token = None
            self.credentials = {key: self.credentials[key] for key in ('device_id', 'child_id')}
            self.policy = None
            self.last_app, self.app_sec = '', 0
            self.last_domain_alert.clear()
            self.ui_events.clear()
            self.store.invalidate_enrollment()
            if self.dns_running:
                self._disable_dns()
            self.explain('Thiết bị đã bị thu hồi hoặc phiên ghép đôi hết hạn. Dữ liệu trên máy đã xóa; theo dõi đã dừng. Nhờ bố mẹ ghép đôi lại nếu cần.')

    def _sync_loop(self):
        while not self.stop_event.is_set():
            try:
                self.sync_once()
            except Exception as error:
                LOG.info('Offline; cached policy retained (%s)', type(error).__name__)
            self.stop_event.wait(60)

    def sync_once(self):
        with self.lock:
            self.counter.roll_day()
            usage_date = self.counter.day
            used, version, visible = self.counter.used, self.policy['version'] if self.policy else 0, self.sharing
        heartbeat = self.request('POST', '/heartbeat', {'policy_version': version, 'used_sec': used,
                                                       'status': 'online', 'ui_visible': visible, 'usage_date': usage_date})
        with self.lock:
            if self.counter.sync(heartbeat['server_time']):
                if self.sharing and self.policy:
                    self.event('quota_warning', 'clock_adjustment')
                    self.explain('Đồng hồ máy đã thay đổi; thời gian sử dụng vẫn được giữ nguyên.')
                else:
                    self.pending_clock_alert = True
            total = heartbeat.get('total_used_sec', self.counter.used)
            self.counter.other_used = max(0, total - self.counter.used)
        # Always process commands BEFORE events, especially purge on reconnect.
        for command in heartbeat.get('commands', []):
            self.apply_command(command)
        pending_purge = self.store.get('pending_purge')
        if pending_purge:
            self._ack(pending_purge)
        if self.policy is None or heartbeat['policy_version'] != self.policy['version']:
            signed = self.request('GET', '/policy')
            with self.lock:
                policy = verify_policy(signed, self.credentials['policy_key'], self.credentials['child_id'],
                                       self.policy['version'] if self.policy else 0)
                self.policy = policy
                self.store.set('signed_policy', signed)
        if not self.store.get('pending_purge'):
            batch = self.store.batch()
            if batch:
                self.request('POST', '/events', {key: value for key, value in batch.items() if key != 'ids'})
                self.store.accept_batch(batch['batch_id'])
        self.store.retention()
        self.store.set('usage', self.counter.snapshot())

    def _ack(self, command_id):
        self.request('POST', f'/commands/{command_id}/ack', {})
        if self.store.get('pending_purge') == command_id:
            self.store.set('pending_purge', None)

    def apply_command(self, command):
        identity, kind, data = command['id'], command['kind'], command.get('data', {})
        with self.lock:
            if not self.store.command_applied(identity):
                if kind == 'lock':
                    self.counter.remote_locked = True
                elif kind == 'unlock':
                    self.counter.remote_locked = False
                elif kind == 'add_time':
                    self.counter.add_time(float(data.get('seconds', 900)))
                    self.event('override_granted', 'extra_time', float(data.get('seconds', 900)))
                elif kind == 'purge':
                    self.store.set('pending_purge', identity)
                    self.store.purge()
                    self.ui_events.clear()
                    self.app_sec = 0
                    self.last_app = ''
                    self.last_domain_alert.clear()
                    self.emit('data_deleted', {})
                else:
                    raise ValueError('Unknown command kind')
                # State + command deduplication committed in one DB transaction.
                with self.store.lock, self.store.db:
                    self.store.db.execute('INSERT OR REPLACE INTO state VALUES (?,?)', ('usage', self.store._encrypt(self.counter.snapshot())))
                    self.store.db.execute('INSERT OR IGNORE INTO commands VALUES (?,?)', (str(identity), time.time()))
        self._ack(identity)

    def on_message(self, message):
        sender, func, data = message.get('id'), message.get('func'), message.get('data', {})
        if sender == -1 and func == 'command':
            self.apply_command(data)
        elif sender == -1 and func in {'sync_restricted_sites', 'policy_changed'}:
            # Only a signed policy can change enforcement rules.
            self.emit('policy_changed', {})
            signed = self.request('GET', '/policy')
            with self.lock:
                self.policy = verify_policy(signed, self.credentials['policy_key'], self.credentials['child_id'],
                                            self.policy['version'] if self.policy else 0)
                self.store.set('signed_policy', signed)
        elif func in {'incoming_message', 'sos_alert', 'error_alert', 'reports_data', 'audit_data', 'request_resolved', 'request_received', 'message_sent'}:
            self.emit(func, data, sender)

    def send_rpc(self, func, data):
        if not isinstance(data, dict):
            return {'ok': False, 'message': 'Dữ liệu không hợp lệ.'}
        if func == 'status_update':
            status = str(data.get('status', '')).lower()
            status = STATUS_ALIASES.get(status, status)
            if status not in {'eating', 'sleeping', 'playing', 'studying', 'outside'}:
                return {'ok': False, 'message': 'Trạng thái không hợp lệ.'}
            payload = {'status': status}
        elif func == 'send_message':
            text = data.get('text')
            if not isinstance(text, str) or not 1 <= len(text.strip()) <= 500:
                return {'ok': False, 'message': 'Tin nhắn cần từ 1 đến 500 ký tự.'}
            payload = {'to': [0], 'text': text.strip()}
        elif func in {'sos', 'unlock_request', 'get_reports', 'get_audit'}:
            payload = {}
        else:
            return {'ok': False, 'message': 'Lệnh không được phép.'}
        if not self.ws.send(func, payload):
            return {'ok': False, 'message': 'Chưa kết nối. Em hãy kiểm tra mạng và thử lại.'}
        if func in {'unlock_request', 'request_extra_time'}:
            self.event('unlock_request', 'extra_time', 0)
        return {'ok': True}
