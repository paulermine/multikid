"""Actual FastAPI routes + actual agent cache/counter/policy/event sync in one process.

The adapter replaces only TLS socket transport; HTTP, validation, auth, database,
policy signing, commands and event ingestion are the real implementations.
"""
import base64
import os

import pytest
from fastapi.testclient import TestClient

from agent.runtime import Runtime
from agent.store import Store
from agent.transport import APIError
from server.db import ActivityEvent, Command, Device, User
from server.security import password_hash
from server.server import create_app

PASSWORD = 'integration-parent-password'


class RouteTransport:
    def __init__(self, client):
        self.client = client
        self.access_token = None
        self.offline = False

    def request(self, method, path, data=None, authenticated=True):
        if self.offline:
            raise OSError('simulated disconnected network')
        headers = {'Authorization': 'Bearer ' + self.access_token} if authenticated else {}
        response = self.client.request(method, path, json=data, headers=headers)
        if response.status_code >= 400:
            raise APIError(response.status_code, str(response.json().get('detail')))
        return response.json()


@pytest.fixture
def integrated(tmp_path):
    app = create_app(database_url=f"sqlite:///{tmp_path / 'server.db'}",
                     master_key=base64.b64encode(os.urandom(32)).decode(), lab=True)
    ctx = app.state.ctx
    with ctx.db.session() as db:
        db.add(User(username='parent', password=password_hash(PASSWORD), role='parent'))
    with TestClient(app, base_url='http://testserver') as client:
        logged = client.post('/auth/login', json={'username': 'parent', 'password': PASSWORD})
        client.headers['X-CSRF-Token'] = logged.json()['csrf_token']
        child = client.post('/children', json={'name': 'An'}).json()
        code = client.post('/enroll/code', json={'child_id': child['id']}).json()['code']
        credentials = client.post('/enroll', json={'code': code, 'fingerprint': 'integration-device'}).json()
        store = Store(tmp_path / 'agent', b'k' * 32)
        store.set('credentials', credentials)
        transport = RouteTransport(client)
        runtime = Runtime(store, transport, dns_port=5539)
        try:
            yield client, ctx, child, runtime, transport, store
        finally:
            store.close()


def test_agent_server_real_signed_policy_and_event_upload(integrated):
    client, ctx, child, runtime, _, store = integrated
    runtime.sync_once()
    assert runtime.policy['child_id'] == child['id']
    assert runtime.policy['version'] == 1
    runtime.sharing = True
    runtime.event('app_stop', 'study.exe', 30)
    runtime.event('domain_query', 'private.school.edu.vn')
    runtime.sync_once()
    assert store.batch() is None
    report = client.get('/reports', params={'child_id': child['id']}).json()
    assert report['total_today_sec'] == 30
    assert report['top_domains'][0]['subject'] == 'school.edu.vn'


def test_agent_server_offline_identical_batch_retry_is_not_double_counted(integrated):
    client, ctx, child, runtime, transport, store = integrated
    runtime.sync_once()
    runtime.sharing = True
    runtime.event('app_stop', 'study.exe', 45)
    pending = store.batch()
    transport.offline = True
    with pytest.raises(OSError):
        runtime.sync_once()
    assert store.batch() == pending
    transport.offline = False
    # Server accepted the first transmission, but its response was lost.
    transport.request('POST', '/events', {k: v for k, v in pending.items() if k != 'ids'})
    runtime.sync_once()
    assert store.batch() is None
    report = client.get('/reports', params={'child_id': child['id']}).json()
    assert report['total_today_sec'] == 45


def test_agent_server_reconnect_purges_queued_history_before_upload(integrated):
    client, ctx, child, runtime, _, store = integrated
    runtime.sync_once()
    runtime.sharing = True
    runtime.event('app_stop', 'private.exe', 45)
    assert store.batch()
    response = client.delete('/children/' + str(child['id']) + '/data')
    assert response.status_code == 200
    runtime.sync_once()
    assert store.batch() is None
    assert not store.get('pending_purge')
    with ctx.db.session() as db:
        assert db.query(ActivityEvent).filter_by(child_id=child['id']).count() == 0
        assert not db.get(Device, runtime.credentials['device_id']).purge_pending
        assert db.query(Command).filter_by(device_id=runtime.credentials['device_id'], acknowledged=True).count() >= 1


def test_agent_server_command_retry_adds_bonus_only_once(integrated):
    client, ctx, child, runtime, _, store = integrated
    runtime.sync_once()
    response = client.post('/commands', json={'child_id': child['id'], 'kind': 'add_time', 'data': {'seconds': 900}})
    assert response.status_code == 200
    command = response.json()['commands'][0]
    runtime.apply_command(command)
    runtime.apply_command(command)
    assert runtime.counter.bonus == 900
    runtime.sync_once()
    assert runtime.counter.bonus == 900


def test_agent_server_policy_update_rejects_modified_cached_quota(integrated):
    client, ctx, child, runtime, _, store = integrated
    runtime.sync_once()
    changed = {key: value for key, value in runtime.policy.items() if key not in {'child_id', 'version'}}
    changed['quota_weekday_min'] = 3
    response = client.put('/policy/' + str(child['id']), json=changed)
    assert response.status_code == 200
    runtime.sync_once()
    assert runtime.policy['quota_weekday_min'] == 3
    assert runtime.policy['version'] == 2
    from agent.policy import verify_policy
    cached = store.get('signed_policy')
    cached['policy']['quota_weekday_min'] = 999
    with pytest.raises(ValueError):
        verify_policy(cached, runtime.credentials['policy_key'], child['id'])


def test_unlock_request_creates_and_uploads_f3_event(integrated):
    _, ctx, child, runtime, _, store = integrated
    runtime.sync_once()
    runtime.sharing = True
    runtime.ws.send = lambda func, data: func == 'unlock_request' and data == {}
    assert runtime.send_rpc('unlock_request', {}) == {'ok': True}
    queued = store.batch()
    assert queued['events'][0]['type'] == 'unlock_request'
    runtime.sync_once()
    with ctx.db.session() as db:
        uploaded = db.query(ActivityEvent).filter_by(child_id=child['id'], type='unlock_request').all()
        assert len(uploaded) == 1
        assert ctx.cipher.decrypt(uploaded[0].subject) == 'extra_time'


def test_agent_server_revocation_erases_cache_and_stops_monitoring(integrated):
    client, _, _, runtime, transport, store = integrated
    runtime.sync_once()
    runtime.sharing = True
    runtime.event('app_stop', 'private.exe', 45)
    assert store.batch()
    device_id = runtime.credentials['device_id']
    assert client.post(f'/devices/{device_id}/revoke').status_code == 200
    with pytest.raises(APIError):
        runtime.request('GET', '/policy')
    assert not runtime.enrolled and runtime.stop_event.is_set()
    assert not runtime.sharing and transport.access_token is None
    assert store.batch() is None
    assert store.get('credentials') is None
    assert store.get('signed_policy') is None


def test_uninstall_refreshes_expired_access_token_before_revocation(integrated, monkeypatch):
    from agent.uninstall import uninstall_device
    client, ctx, _, runtime, transport, store = integrated
    monkeypatch.setenv('MULTIKID_AGENT_KEY', base64.b64encode(b'k' * 32).decode())
    device_id = runtime.credentials['device_id']
    with ctx.db.session() as db:
        db.get(Device, device_id).access_expires = 0
    uninstall_device(store.directory, 'parent', PASSWORD, transport=transport)
    with ctx.db.session() as db:
        assert db.get(Device, device_id).revoked is True


def test_ws_client_refreshes_expired_token_on_1008_and_delivers_command(integrated, monkeypatch):
    import json
    from threading import Event
    from websockets.exceptions import ConnectionClosed
    from websockets.frames import Close
    from agent.ws import WSClient

    _, ctx, child, runtime, _, store = integrated
    with ctx.db.session() as db:
        db.get(Device, runtime.credentials['device_id']).access_expires = 0

    delivered = Event()
    attempts = []

    class FakeStream:
        def __init__(self, attempt):
            self.attempt = attempt
            self.socket = object()
            self.sent = []
            self.step = 0

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def send(self, payload):
            self.sent.append(json.loads(payload))

        def recv(self, timeout=None):
            if self.attempt == 1:
                raise ConnectionClosed(Close(1008, 'expired'), None)
            self.step += 1
            if self.step == 1:
                return json.dumps({'id': -1, 'func': 'hello_ack', 'data': {'role': 'kid', 'child_id': child['id']}})
            if self.step == 2:
                return json.dumps({'id': -1, 'func': 'command', 'data': {'id': 'ws-lock-1', 'kind': 'lock', 'data': {}}})
            delivered.set()
            raise TimeoutError()

    def fake_connect(*args, **kwargs):
        attempts.append(len(attempts) + 1)
        return FakeStream(attempts[-1])

    runtime.transport.ws_url = 'wss://testserver/ws'
    runtime.transport.context = None
    runtime.transport.verify_socket = lambda sock: None
    runtime._ack = lambda cmd_id: None
    monkeypatch.setattr('websockets.sync.client.connect', fake_connect)

    ws = WSClient(runtime.transport, lambda: runtime.credentials, runtime.on_message,
                  on_auth_error=runtime.refresh_credentials)
    ws.start()
    try:
        assert delivered.wait(5)
        assert runtime.counter.remote_locked is True
        assert len(attempts) >= 2
    finally:
        ws.stop()
