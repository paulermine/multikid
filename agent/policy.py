"""Pure policy verification and monotonic screen-time accounting."""
import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import math
import time
from zoneinfo import ZoneInfo


def canonical(policy):
    return json.dumps(policy, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()


def verify_policy(envelope, key, child_id, minimum_version=0):
    policy = envelope.get('policy', {})
    signature = envelope.get('signature', '')
    expected = hmac.new(base64.b64decode(key, validate=True), canonical(policy), hashlib.sha256).hexdigest()
    if not isinstance(signature, str) or not hmac.compare_digest(signature, expected):
        raise ValueError('Policy signature mismatch')
    if policy.get('child_id') != child_id or type(policy.get('version')) is not int or policy['version'] < minimum_version:
        raise ValueError('Wrong child or policy rollback')
    matrix = policy.get('schedule')
    if (not isinstance(matrix, list) or len(matrix) != 7 or
            any(not isinstance(row, list) or len(row) != 48 or any(type(x) is not bool for x in row) for row in matrix)):
        raise ValueError('Policy schedule must be 7 x 48 booleans')
    for name in ('quota_weekday_min', 'quota_weekend_min'):
        if type(policy.get(name)) is not int or not 0 <= policy[name] <= 1440:
            raise ValueError('Invalid quota')
    if 'app_group_budgets_min' in policy:
        budgets = policy['app_group_budgets_min']
        if not isinstance(budgets, dict) or set(budgets) - {'study', 'games', 'general'}:
            raise ValueError('Invalid app group budgets')
        for mins in budgets.values():
            if mins is not None and (type(mins) is not int or not 0 <= mins <= 1440):
                raise ValueError('Invalid app group budget value')
    if not 1 <= policy.get('expires_days', 7) <= 30:
        raise ValueError('Invalid policy expiry')
    return policy


def _match_app_group(rules, app_name, app_hash):
    name, digest = (app_name or '').casefold(), (app_hash or '').casefold()
    for rule in rules or ():
        expected_hash = str(rule.get('sha256', '')).casefold()
        expected_name = str(rule.get('name', '')).casefold()
        if expected_hash and digest and digest == expected_hash:
            return rule.get('group', 'general')
        if not expected_hash and name and name == expected_name:
            return rule.get('group', 'general')
        if name and name == expected_name and not digest:
            return rule.get('group', 'general')
    return None


class ScreenTime:
    """Monotonic durations, trusted server anchored calendar, no clock-reset quota gains.

    On an offline reboot quota remains on the last trusted day, intentionally
    conservative. A continuous monotonic calendar can advance a daily budget;
    an authenticated heartbeat corrects the calendar after reconnect.
    """
    def __init__(self, state=None, *, clock=time.monotonic, wall=time.time):
        state = state or {}
        self.clock, self.wall = clock, wall
        self.last_mono = clock()
        self.last_wall = wall()
        self.anchor_mono = self.last_mono
        self.anchor_ts = float(state.get('trusted_ts', self.last_wall))
        self.trusted = bool(state.get('trusted_ts'))
        self.day = state.get('day', self.datetime().date().isoformat())
        self.used = float(state.get('used_sec', 0))
        self.other_used = float(state.get('other_used_sec', 0))
        self.bonus = float(state.get('bonus_sec', 0))
        self.warned = set(state.get('warned', []))
        self.grace_start = state.get('grace_used_sec')
        self.grace_elapsed = float(state.get('grace_elapsed', 0))
        self.last_sync = float(state.get('last_sync', 0))
        self.remote_locked = bool(state.get('remote_locked', False))
        self.group_used = {str(k): float(v) for k, v in state.get('group_used', {}).items()}
        self.clock_alerted = False

    def datetime(self):
        return datetime.fromtimestamp(self.anchor_ts + max(0, self.clock() - self.anchor_mono), timezone.utc).astimezone(ZoneInfo('Asia/Ho_Chi_Minh'))

    def sync(self, server_time):
        server = datetime.fromisoformat(server_time.replace('Z', '+00:00'))
        if server.tzinfo is None:
            raise ValueError('Server time must be timezone-aware')
        wall_now = self.wall()
        tampered = abs(wall_now - server.timestamp()) > 30 and not self.clock_alerted
        if abs(wall_now - server.timestamp()) > 30:
            self.clock_alerted = True
        else:
            self.clock_alerted = False
        self.last_wall = wall_now
        # Never rewind a trusted calendar. Wall-clock manipulation cannot reset usage.
        ts = max(server.timestamp(), self.anchor_ts + max(0, self.clock() - self.anchor_mono)) if self.trusted else server.timestamp()
        self.anchor_ts, self.anchor_mono, self.trusted = ts, self.clock(), True
        self.last_sync = ts
        self.roll_day()
        return tampered

    def roll_day(self):
        today = self.datetime().date().isoformat()
        if self.trusted and today > self.day:
            self.day, self.used, self.bonus = today, 0.0, 0.0
            self.other_used = 0.0
            self.group_used.clear()
            self.warned.clear()
            self.grace_start, self.grace_elapsed = None, 0.0

    def snapshot(self):
        return {'trusted_ts': self.anchor_ts + max(0, self.clock() - self.anchor_mono), 'day': self.day,
                'used_sec': self.used, 'other_used_sec': self.other_used, 'bonus_sec': self.bonus, 'warned': sorted(self.warned),
                'grace_used_sec': self.grace_start, 'grace_elapsed': self.grace_elapsed,
                'last_sync': self.last_sync, 'remote_locked': self.remote_locked,
                'group_used': {k: round(v, 3) for k, v in self.group_used.items()}}

    def add_time(self, seconds):
        if not math.isfinite(seconds) or not 0 < seconds <= 86400:
            raise ValueError('Invalid bonus')
        self.bonus += seconds
        self.grace_start, self.grace_elapsed = None, 0.0
        self.warned.clear()

    def tick(self, policy, *, idle_sec=0, locked=False, app_name='', app_hash=''):
        now, wall = self.clock(), self.wall()
        elapsed = max(0.0, now - self.last_mono)
        # Suspends must not be counted as interactive time. Windows reports idle
        # after resume; cap huge gaps in the sampling thread as a second guard.
        elapsed = min(elapsed, 5.0)
        drift = (wall - self.last_wall) - (now - self.last_mono)
        self.last_mono, self.last_wall = now, wall
        alerts = []
        if abs(drift) > 30:
            alerts.append('clock_adjustment')
            self.clock_alerted = True
        self.roll_day()
        current = self.datetime()
        # Calendar derives from the trusted anchor plus monotonic elapsed time.
        quota = policy['quota_weekend_min' if current.weekday() >= 5 else 'quota_weekday_min'] * 60 + self.bonus
        active = not locked and idle_sec < 300
        if active:
            self.used += elapsed
            group = _match_app_group(policy.get('app_rules', []), app_name, app_hash)
            if group:
                self.group_used[group] = self.group_used.get(group, 0.0) + elapsed
        budgets = policy.get('app_group_budgets_min') or {}
        blocked_groups = sorted(
            g for g, mins in budgets.items()
            if mins is not None and self.group_used.get(g, 0.0) >= mins * 60
        )
        remaining = max(0.0, quota - self.used - self.other_used)
        for threshold in (600, 300, 60):
            if 0 < remaining <= threshold <= quota and threshold not in self.warned:
                alerts.append(f'quota_{threshold}')
                self.warned.add(threshold)
        allowed = policy['schedule'][current.weekday()][current.hour * 2 + current.minute // 30]
        expired = not self.trusted or self.anchor_ts + max(0, now - self.anchor_mono) - self.last_sync > policy.get('expires_days', 7) * 86400
        reason = 'parent_lock' if self.remote_locked else ('policy_expired' if expired else ('schedule' if not allowed else None))
        if remaining <= 0 and reason is None:
            if self.grace_start is None:
                self.grace_start = self.used
                alerts.append('grace_60')
            else:
                # Grace is elapsed monotonic time, including idle/locked intervals.
                self.grace_elapsed += elapsed
            if self.grace_elapsed >= 60:
                reason = 'quota_exhausted'
        return {'used_sec': round(self.used, 3), 'quota_sec': quota, 'remaining_sec': round(remaining, 3),
                'active_sec': elapsed if active else 0, 'lock_reason': reason, 'alerts': alerts,
                'grace_sec': max(0, 60 - self.grace_elapsed) if self.grace_start is not None else None,
                'group_used': {k: round(v, 3) for k, v in self.group_used.items()},
                'blocked_groups': blocked_groups}
