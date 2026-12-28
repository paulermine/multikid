"""Portable deterministic checks; Windows acceptance must be performed separately."""
import base64
from datetime import datetime, timezone
import hashlib
import hmac
from pathlib import Path
import struct
import tempfile
import time
import unittest
from unittest.mock import Mock

from agent.apps import executable_hash, match_app, protected_executable
from agent.dns_proxy import DNSProxy, dns_name, parse_question
from agent.matcher import matches, normalize_domain, registrable_domain
from agent.policy import ScreenTime, canonical, verify_policy
from agent.store import Store
from agent.transport import Transport


def policy(quota=90):
    return {'child_id': 1, 'version': 1, 'quota_weekday_min': quota, 'quota_weekend_min': quota,
            'schedule': [[True] * 48 for _ in range(7)], 'restricted_sites': [], 'app_rules': [], 'expires_days': 7}


class Clock:
    def __init__(self):
        self.mono = 1000.0
        self.wall = datetime(2026, 11, 16, 12, tzinfo=timezone.utc).timestamp()

    def advance(self, seconds, wall=None):
        self.mono += seconds
        self.wall += seconds if wall is None else wall

    def counter(self):
        counter = ScreenTime(clock=lambda: self.mono, wall=lambda: self.wall)
        counter.sync(datetime.fromtimestamp(self.wall, timezone.utc).isoformat())
        return counter


def query(domain, qtype=1):
    return struct.pack('!6H', 1234, 0x0100, 1, 0, 0, 0) + dns_name(domain) + struct.pack('!HH', qtype, 1)


class CounterTests(unittest.TestCase):
    def test_actual_time_not_idle_or_locked(self):
        clock = Clock()
        counter = clock.counter()
        for locked, idle, expected in [(False, 0, 1), (False, 300, 1), (True, 0, 1), (False, 299, 2)]:
            clock.advance(1)
            self.assertEqual(counter.tick(policy(), idle_sec=idle, locked=locked)['used_sec'], expected)

    def test_wall_clock_rollback_cannot_replenish(self):
        clock = Clock()
        counter = clock.counter()
        clock.advance(1)
        counter.tick(policy())
        clock.advance(1, wall=-10800)
        result = counter.tick(policy())
        self.assertEqual(result['used_sec'], 2)
        self.assertIn('clock_adjustment', result['alerts'])
        self.assertEqual(counter.day, '2026-11-16')

    def test_offline_clock_rollback_is_detected_when_sync_returns(self):
        clock = Clock()
        counter = clock.counter()
        counter.used = 123
        server_timestamp = clock.wall + 60
        clock.advance(60, wall=-3600)
        server_time = datetime.fromtimestamp(server_timestamp, timezone.utc).isoformat()
        self.assertTrue(counter.sync(server_time))
        self.assertFalse(counter.sync(server_time))
        self.assertEqual(counter.used, 123)
        self.assertTrue(counter.clock_alerted)

    def test_schedule_blocks_immediately_without_grace(self):
        clock = Clock()
        counter = clock.counter()
        p = policy()
        p['schedule'] = [[False] * 48 for _ in range(7)]
        clock.advance(1)
        self.assertEqual(counter.tick(p)['lock_reason'], 'schedule')

    def test_quota_has_full_sixty_second_grace(self):
        clock = Clock()
        counter = clock.counter()
        p = policy(1)
        for _ in range(60):
            clock.advance(1)
            result = counter.tick(p)
        self.assertIn('grace_60', result['alerts'])
        self.assertIsNone(result['lock_reason'])
        for _ in range(59):
            clock.advance(1)
            result = counter.tick(p)
            self.assertIsNone(result['lock_reason'])
        clock.advance(1)
        self.assertEqual(counter.tick(p)['lock_reason'], 'quota_exhausted')

    def test_warnings_cross_ten_five_one_once(self):
        clock = Clock()
        counter = clock.counter()
        counter.used = 90 * 60 - 601
        seen = []
        for _ in range(601):
            clock.advance(1)
            seen.extend(counter.tick(policy())['alerts'])
        self.assertEqual([x for x in seen if x.startswith('quota_')], ['quota_600', 'quota_300', 'quota_60'])

    def test_remote_lock_and_bonus_are_persistent(self):
        clock = Clock()
        counter = clock.counter()
        counter.add_time(900)
        counter.remote_locked = True
        snapshot = counter.snapshot()
        restored = ScreenTime(snapshot, clock=lambda: clock.mono, wall=lambda: clock.wall)
        self.assertEqual(restored.bonus, 900)
        self.assertEqual(restored.tick(policy())['lock_reason'], 'parent_lock')

    def test_offline_expiry_and_online_day_reset(self):
        clock = Clock()
        counter = clock.counter()
        counter.used = 500
        clock.advance(8 * 86400)
        self.assertEqual(counter.tick(policy(), locked=True)['lock_reason'], 'policy_expired')
        self.assertEqual(counter.used, 0)
        counter.sync(datetime.fromtimestamp(clock.wall, timezone.utc).isoformat())
        self.assertEqual(counter.used, 0)

    def test_multi_device_other_usage_does_not_recount_locally(self):
        clock = Clock()
        counter = clock.counter()
        counter.used, counter.other_used = 30, 20
        clock.advance(1)
        result = counter.tick(policy(1))
        self.assertEqual(result['used_sec'], 31)
        self.assertEqual(result['remaining_sec'], 9)


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.raw = b'x' * 32
        self.key = base64.b64encode(self.raw).decode()

    def signed(self, p):
        return {'policy': p, 'signature': hmac.new(self.raw, canonical(p), hashlib.sha256).hexdigest()}

    def test_signature_accepts_canonical_policy(self):
        p = policy()
        self.assertEqual(verify_policy(self.signed(p), self.key, 1), p)

    def test_signature_rejects_tampering(self):
        value = self.signed(policy())
        value['policy']['quota_weekday_min'] = 1440
        with self.assertRaises(ValueError):
            verify_policy(value, self.key, 1)

    def test_child_binding_and_rollback(self):
        value = self.signed(policy())
        for child, minimum in [(2, 0), (1, 2)]:
            with self.assertRaises(ValueError):
                verify_policy(value, self.key, child, minimum)

    def test_signed_bad_matrix_still_rejected(self):
        p = policy()
        p['schedule'][0] = [True]
        with self.assertRaises(ValueError):
            verify_policy(self.signed(p), self.key, 1)


class PersistenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.key = b'k' * 32
        self.store = Store(self.temp.name, self.key)

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_sensitive_values_not_plaintext(self):
        self.store.set('secret', {'text': 'private-test-value'})
        self.assertEqual(self.store.get('secret'), {'text': 'private-test-value'})
        raw = self.store.db.execute('SELECT value FROM state').fetchone()[0]
        self.assertNotIn(b'private-test-value', raw)

    def test_retry_batch_survives_process_restart_and_deduplicates(self):
        self.store.add_event({'type': 'app_stop', 'subject': 'test.exe'})
        first = self.store.batch()
        self.store.close()
        self.store = Store(self.temp.name, self.key)
        self.assertEqual(self.store.batch(), first)
        self.store.accept_batch(first['batch_id'])
        self.assertIsNone(self.store.batch())

    def test_delete_discards_unacknowledged_batch_but_retains_enrollment(self):
        self.store.set('credentials', {'device_id': 'abc'})
        self.store.add_event({'subject': 'private.example'})
        self.store.batch()
        self.store.purge()
        self.assertIsNone(self.store.batch())
        self.assertEqual(self.store.get('credentials'), {'device_id': 'abc'})

    def test_ninety_day_retention(self):
        self.store.add_event({'subject': 'old.example'})
        self.store.db.execute('UPDATE outbox SET created=?', (time.time() - 91 * 86400,))
        self.store.db.commit()
        self.store.retention()
        self.assertIsNone(self.store.batch())

    def test_commands_deduplicate_after_restart(self):
        self.store.mark_command('id1')
        self.assertTrue(self.store.command_applied('id1'))
        self.assertFalse(self.store.command_applied('id2'))


class NetworkAndAppTests(unittest.TestCase):
    def test_domain_suffix_boundary(self):
        self.assertTrue(matches('sub.example.com', 'example.com'))
        self.assertFalse(matches('badexample.com', 'example.com'))
        self.assertIsNone(normalize_domain('https://example.com/private?q=secret'))

    def test_registrable_domain_hides_subdomain(self):
        self.assertEqual(registrable_domain('private.student.school.edu.vn'), 'school.edu.vn')
        self.assertEqual(registrable_domain('mail.example.com'), 'example.com')
        self.assertEqual(registrable_domain('child.blocked.example'), 'blocked.example')

    def test_renamed_app_blocked_by_hash(self):
        digest = hashlib.sha256(b'fixture executable').hexdigest()
        rules = [{'name': 'notepad.exe', 'sha256': digest, 'action': 'block'}]
        self.assertIsNotNone(match_app('game.exe', digest, rules))
        self.assertIsNone(match_app('notepad.exe', '0' * 64, rules))

    def test_renamed_executable_cannot_impersonate_protected_python(self):
        with tempfile.TemporaryDirectory() as directory:
            child_copy = Path(directory) / 'child' / 'python.exe'
            approved = Path(directory) / 'admin' / 'python.exe'
            self.assertFalse(protected_executable(child_copy, interpreter=approved))
            self.assertTrue(protected_executable(approved, interpreter=approved))

    def test_allowlist_requires_name_and_hash(self):
        rules = [{'name': 'study.exe', 'sha256': 'a' * 64, 'action': 'allow'}]
        self.assertIsNone(match_app('study.exe', 'a' * 64, rules))
        self.assertIsNotNone(match_app('study.exe', 'b' * 64, rules))

    def test_app_group_budget_exhaustion_blocks_only_its_group(self):
        clock = Clock()
        counter = clock.counter()
        p = policy()
        p['app_rules'] = [{'name': 'game.exe', 'sha256': 'a' * 64, 'action': 'allow', 'group': 'games'},
                          {'name': 'study.exe', 'sha256': 'b' * 64, 'action': 'allow', 'group': 'study'}]
        p['app_group_budgets_min'] = {'games': 1, 'study': None}
        for _ in range(12):
            clock.advance(5)
            state = counter.tick(p, app_name='game.exe', app_hash='a' * 64)
        self.assertIn('games', state['blocked_groups'])
        self.assertEqual(state['group_used']['games'], 60)
        self.assertEqual(match_app('game.exe', 'a' * 64, p['app_rules'], state['blocked_groups'])['action'], 'block')
        self.assertIsNone(match_app('study.exe', 'b' * 64, p['app_rules'], state['blocked_groups']))

    def test_hash_reads_contents(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'app.exe'
            path.write_bytes(b'fixture executable')
            self.assertEqual(executable_hash(path), hashlib.sha256(path.read_bytes()).hexdigest())

    def test_dns_nxdomain_subdomains_and_canary(self):
        dns = DNSProxy(lambda: ['blocked.example'])
        for domain in ['blocked.example', 'child.blocked.example', 'use-application-dns.net']:
            result = dns.handle(query(domain))
            self.assertEqual(result[3] & 15, 3)
        self.assertEqual(dns.decision('notblocked.example'), 'allow')

    def test_dns_safesearch_cname(self):
        dns = DNSProxy()
        result = dns.handle(query('www.google.com'))
        self.assertEqual(struct.unpack('!H', result[6:8])[0], 1)
        self.assertIn(dns_name('forcesafesearch.google.com'), result)

    def test_dns_malformed_compression_is_rejected(self):
        packet = struct.pack('!6H', 1, 0x0100, 1, 0, 0, 0) + b'\xc0\x0c' + struct.pack('!HH', 1, 1)
        with self.assertRaises(ValueError):
            parse_question(packet)

    def test_unsafe_or_unpinned_transport_rejected(self):
        with self.assertRaises(ValueError):
            Transport('http://localhost:8000', 'a' * 64)
        with self.assertRaises(ValueError):
            Transport('https://localhost:8443', 'missing')

    def test_pin_mismatch_fails_closed(self):
        transport = Transport('https://localhost', 'a' * 64)
        sock = Mock()
        sock.getpeercert.return_value = b'wrong certificate'
        with self.assertRaises(Exception):
            transport.verify_socket(sock)


class AgentServerContractTests(unittest.TestCase):
    def setUp(self):
        from agent.runtime import Runtime
        from server.schemas import PolicyInput
        from server.security import sign_policy
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(self.temp.name, b'k' * 32)
        self.credentials = {'device_id': 'test-device', 'child_id': 1, 'access_token': 'test-access',
                            'refresh_token': 'test-refresh', 'policy_key': base64.b64encode(b'p' * 32).decode()}
        self.store.set('credentials', self.credentials)
        self.policy = {**PolicyInput().model_dump(), 'child_id': 1, 'version': 1}
        self.signed = {'policy': self.policy, 'signature': sign_policy(self.policy, self.credentials['policy_key'])}
        self.store.set('signed_policy', self.signed)
        self.transport = Mock()
        self.runtime = Runtime(self.store, self.transport, dns_port=5539)
        self.runtime.sharing = True
        self.runtime.counter.sync(datetime.now(timezone.utc).isoformat())

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_server_signature_is_accepted_by_real_agent(self):
        self.assertEqual(self.runtime.policy, self.policy)
        self.signed['policy']['version'] = 2
        with self.assertRaises(ValueError):
            verify_policy(self.signed, self.credentials['policy_key'], 1)

    def test_agent_events_satisfy_exact_server_schema(self):
        from server.schemas import EventBatch
        self.runtime.event('app_stop', 'study.exe', 30)
        self.runtime.event('domain_query', 'private.school.edu.vn', 0)
        batch = self.store.batch()
        accepted = EventBatch.model_validate({key: value for key, value in batch.items() if key != 'ids'})
        self.assertEqual(len(accepted.events), 2)
        self.assertEqual(accepted.events[1].subject, 'school.edu.vn')
        self.assertEqual(set(batch['events'][0]), {'ts', 'device_id', 'child_id', 'type', 'subject', 'duration_sec', 'policy_id'})

    def test_purge_ack_failure_keeps_upload_fence_and_clears_stale_batch(self):
        self.runtime.event('app_stop', 'private.exe', 30)
        self.assertIsNotNone(self.store.batch())
        self.runtime._ack = Mock(side_effect=OSError('offline'))
        with self.assertRaises(OSError):
            self.runtime.apply_command({'id': 'purge-1', 'kind': 'purge', 'data': {'generation': 'g1'}})
        self.assertIsNone(self.store.batch())
        self.assertEqual(self.store.get('pending_purge'), 'purge-1')
        self.runtime.event('app_stop', 'new.exe', 30)
        self.assertIsNone(self.store.batch())

    def test_duplicate_extra_time_command_is_applied_only_once(self):
        self.runtime._ack = Mock()
        command = {'id': 'extra-1', 'kind': 'add_time', 'data': {'seconds': 900}}
        self.runtime.apply_command(command)
        self.runtime.apply_command(command)
        self.assertEqual(self.runtime.counter.bonus, 900)
        self.assertEqual(self.runtime._ack.call_count, 2)

    def test_heartbeat_usage_date_is_validated_by_server(self):
        from server.schemas import Heartbeat
        captured = []
        def request(method, path, data=None):
            if path == '/heartbeat':
                captured.append(Heartbeat.model_validate(data))
                return {'server_time': datetime.now(timezone.utc).isoformat(), 'policy_version': 1,
                        'total_used_sec': self.runtime.counter.used, 'commands': []}
            return {'ok': True}
        self.runtime.request = request
        self.runtime.sync_once()
        self.assertEqual(captured[0].usage_date.isoformat(), self.runtime.counter.day)


if __name__ == '__main__':
    unittest.main()
