"""Unit and integration coverage for real FastAPI/SQLAlchemy and WebSocket paths."""
import base64
import os
import time
import uuid
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from server.db import ActivityEvent, Audit, Child, Device, Enrollment, User
from server.schemas import AppRule, EventInput, PolicyInput, SiteInput, domain, registrable
from server.security import Cipher, password_hash, password_verify, sign_policy
from server.server import create_app

PASSWORD = "test-parent-password"


@pytest.fixture
def env(tmp_path):
    app = create_app(database_url=f"sqlite:///{tmp_path / 'test.db'}", master_key=base64.b64encode(os.urandom(32)).decode(), lab=True)
    ctx = app.state.ctx
    with ctx.db.session() as db:
        db.add_all([User(username="parent", password=password_hash(PASSWORD), role="parent"),
                    User(username="other", password=password_hash(PASSWORD), role="parent")])
    with TestClient(app, base_url="http://testserver") as client:
        login = client.post("/auth/login", json={"username": "parent", "password": PASSWORD})
        client.headers["X-CSRF-Token"] = login.json()["csrf_token"]
        child = client.post("/children", json={"name": "An"}).json()
        code = client.post("/enroll/code", json={"child_id": child["id"]}).json()["code"]
        device = client.post("/enroll", json={"code": code, "fingerprint": "test-device-fingerprint"}).json()
        yield app, client, ctx, child, device


def device_headers(device):
    return {"Authorization": "Bearer " + device["access_token"]}


def event(device, **extra):
    return {"ts": datetime.now(timezone.utc).isoformat(), "device_id": device["device_id"],
            "child_id": device["child_id"], "type": "app_stop", "subject": "notepad.exe",
            "duration_sec": 60, "policy_id": 1, **extra}


def batch(client, device, events=None, batch_id=None):
    return client.post("/events", json={"batch_id": batch_id or str(uuid.uuid4()), "events": events or [event(device)]}, headers=device_headers(device))


# At least fifteen independent unit cases, in addition to integration tests below.
@pytest.mark.parametrize("value", ["https://school.edu/path", "school.edu:443", "user@school.edu", "bad domain", "a..com", "-bad.com"])
def test_unit_domain_rejects_url_and_malformed(value):
    with pytest.raises(ValueError):
        domain(value)


def test_unit_domain_normalization():
    assert domain("EXAMPLE.COM.") == "example.com"


def test_unit_registrable_privacy():
    assert registrable("private.mail.school.edu.vn") == "school.edu.vn"
    assert registrable("child.page.blocked.example") == "blocked.example"


def test_unit_password_hash_scrypt():
    encoded = password_hash(PASSWORD)
    assert encoded.startswith("$scrypt$") and password_verify(PASSWORD, encoded)
    assert not password_verify("incorrect", encoded)


def test_unit_short_password_rejected():
    with pytest.raises(ValueError):
        password_hash("short")


def test_unit_aes_gcm_roundtrip_and_random_nonce():
    cipher = Cipher(base64.b64encode(os.urandom(32)).decode())
    a, b = cipher.encrypt("sensitive"), cipher.encrypt("sensitive")
    assert a != b and cipher.decrypt(a) == "sensitive"


def test_unit_aes_gcm_tamper_rejected():
    cipher = Cipher(base64.b64encode(os.urandom(32)).decode())
    raw = bytearray(base64.b64decode(cipher.encrypt("hello")))
    raw[-1] ^= 1
    with pytest.raises(Exception):
        cipher.decrypt(base64.b64encode(raw).decode())


def test_unit_signature_canonical():
    key = base64.b64encode(os.urandom(32)).decode()
    assert sign_policy({"a": 1, "b": 2}, key) == sign_policy({"b": 2, "a": 1}, key)
    assert sign_policy({"a": 1}, key) != sign_policy({"a": 2}, key)


def test_unit_policy_shape():
    with pytest.raises(ValidationError):
        PolicyInput(schedule=[[True] * 48] * 6)
    with pytest.raises(ValidationError):
        PolicyInput(schedule=[[1] * 48] * 7)


def test_unit_app_hash_required():
    with pytest.raises(ValidationError):
        AppRule(name="game.exe", sha256="", action="block")


def test_unit_event_schema_exact():
    obj = {"ts": datetime.now(timezone.utc), "device_id": "device", "child_id": 1, "type": "app_stop", "subject": "game.exe", "duration_sec": 5, "policy_id": 1}
    with pytest.raises(ValidationError):
        EventInput(**obj, url="https://example.com/private")
    with pytest.raises(ValidationError):
        EventInput(**{**obj, "subject": "https://example.com/private"})


def test_unit_event_timezone_required():
    with pytest.raises(ValidationError):
        EventInput(ts=datetime.now(), device_id="d", child_id=1, type="locked", subject="quota", duration_sec=0, policy_id=1)


def test_unit_category_enum():
    with pytest.raises(ValidationError):
        SiteInput(domain="example.com", category="arbitrary")


def test_unit_policy_quiet_hours():
    with pytest.raises(ValidationError):
        PolicyInput(quiet_hours={"start": "25:00", "end": "7"})


def test_integration_enrollment_single_use_and_signature(env):
    _, client, ctx, child, device = env
    with ctx.db.session() as db:
        enrollment = db.query(Enrollment).first()
        assert enrollment.used
        assert db.get(Device, device["device_id"]).access_expires - time.time() <= 900
    signed = client.get("/policy", headers=device_headers(device)).json()
    assert sign_policy(signed["policy"], device["policy_key"]) == signed["signature"]
    assert signed["policy"]["child_id"] == child["id"]
    assert len(signed["policy"]["schedule"]) == 7
    code = client.post("/enroll/code", json={"child_id": child["id"]}).json()["code"]
    assert client.post("/enroll", json={"code": code, "fingerprint": "new-machine"}).status_code == 200
    assert client.post("/enroll", json={"code": code, "fingerprint": "new-machine"}).status_code == 400


def test_integration_events_idempotency_reports_and_at_rest_encryption(env):
    _, client, ctx, child, device = env
    body = [event(device), event(device, type="domain_query", subject="private.school.edu.vn", duration_sec=0)]
    key = str(uuid.uuid4())
    assert batch(client, device, body, key).json()["accepted"] == 2
    assert batch(client, device, body, key).json()["duplicate"] is True
    assert batch(client, device, [event(device)], key).status_code == 409
    report = client.get("/reports", params={"child_id": child["id"]}).json()
    assert report["total_today_sec"] == 60
    assert report["top_domains"] == [{"subject": "school.edu.vn", "count": 1}]
    with ctx.db.session() as db:
        assert all("notepad" not in x.subject and "school" not in x.subject for x in db.query(ActivityEvent))
        assert "An" not in db.get(Child, child["id"]).name


def test_integration_csrf_ownership_and_child_role(env):
    app, client, _, child, device = env
    assert client.post("/children", json={"name": "Bad"}, headers={"X-CSRF-Token": "wrong"}).status_code == 403
    assert client.post("/children", json={"name": "Bad"}, headers=device_headers(device)).status_code == 403
    assert batch(client, device, [event(device, child_id=999)]).status_code == 403
    with TestClient(app, base_url="http://testserver") as other:
        login = other.post("/auth/login", json={"username": "other", "password": PASSWORD})
        other.headers["X-CSRF-Token"] = login.json()["csrf_token"]
        assert other.get("/policy", params={"child_id": child["id"]}).status_code == 404
        assert other.get("/reports", params={"child_id": child["id"]}).status_code == 404
        assert other.delete(f"/children/{child['id']}/data").status_code == 404
        assert other.get("/devices").json() == []


def test_integration_admin_role_can_manage_own_family(env):
    app, _, ctx, _, _ = env
    with ctx.db.session() as db:
        db.add(User(username='admin', password=password_hash(PASSWORD), role='admin'))
    with TestClient(app, base_url='http://testserver') as admin:
        login = admin.post('/auth/login', json={'username': 'admin', 'password': PASSWORD})
        assert login.status_code == 200
        admin.headers['X-CSRF-Token'] = login.json()['csrf_token']
        child = admin.post('/children', json={'name': 'Admin child'})
        assert child.status_code == 201
        command = admin.post('/commands', json={'child_id': child.json()['id'], 'kind': 'lock', 'data': {}})
        assert command.status_code == 200
        own_policy = admin.get('/policy', params={'child_id': child.json()['id']})
        assert own_policy.status_code == 200
        assert own_policy.json()['policy']['child_id'] == child.json()['id']


def test_integration_refresh_rotates_and_revoke_blocks(env):
    _, client, _, _, device = env
    refreshed = client.post("/auth/refresh", json={"device_id": device["device_id"], "refresh_token": device["refresh_token"]})
    assert refreshed.status_code == 200
    assert refreshed.json()["policy_key"] == device["policy_key"]
    assert client.get("/policy", headers=device_headers(device)).status_code == 401
    assert client.post("/auth/refresh", json={"device_id": device["device_id"], "refresh_token": device["refresh_token"]}).status_code == 401
    device = refreshed.json()
    assert client.post(f"/devices/{device['device_id']}/revoke").status_code == 200
    assert client.get("/policy", headers=device_headers(device)).status_code == 401


def test_integration_remote_command_fallback_and_purge_fence(env):
    _, client, _, child, device = env
    assert batch(client, device).status_code == 200
    command = client.post("/commands", json={"child_id": child["id"], "kind": "add_time", "data": {"seconds": 900}}).json()["commands"][0]
    beat = lambda: client.post("/heartbeat", headers=device_headers(device), json={"policy_version": 1, "used_sec": 60}).json()
    assert command["id"] in [c["id"] for c in beat()["commands"]]
    assert client.post(f"/commands/{command['id']}/ack", headers=device_headers(device), json={}).status_code == 200
    assert beat()["commands"] == []
    stale = event(device)
    assert client.delete(f"/children/{child['id']}/data").json()["pending_devices"] == 1
    assert client.get("/reports", params={"child_id": child["id"]}).json()["total_today_sec"] == 0
    assert batch(client, device).status_code == 409
    purge = next(c for c in beat()["commands"] if c["kind"] == "purge")
    assert client.post(f"/commands/{purge['id']}/ack", headers=device_headers(device), json={}).status_code == 200
    assert batch(client, device, [stale]).status_code == 422
    assert batch(client, device).status_code == 200


def test_integration_websocket_routing_identity_and_role(env):
    _, client, _, child, device = env
    csrf = client.headers["x-csrf-token"]
    with client.websocket_connect("/ws") as parent:
        parent.send_json({"id": 0, "func": "hello", "data": {"role": "parent", "csrf_token": csrf}})
        assert parent.receive_json()["func"] == "hello_ack"
        parent.send_json({"id": 0, "func": "get_all_kids", "data": {}})
        assert parent.receive_json()["data"][0]["name"] == "An"
        with client.websocket_connect("/ws") as kid:
            kid.send_json({"id": child["id"], "func": "hello", "data": {"role": "kid", "token": device["access_token"], "device_id": device["device_id"]}})
            assert kid.receive_json()["func"] == "hello_ack"
            assert parent.receive_json()["func"] == "status_changed"
            kid.send_json({"id": child["id"], "func": "send_message", "data": {"to": [0], "text": "Help with homework"}})
            assert parent.receive_json()["data"]["text"] == "Help with homework"
            assert kid.receive_json()["func"] == "message_sent"
            kid.send_json({"id": 0, "func": "get_all_kids", "data": {}})
            assert kid.receive_json()["func"] == "error_alert"
            kid.send_json({"id": child["id"], "func": "add_restricted_site", "data": {"domain": "example.com"}})
            assert kid.receive_json()["func"] == "error_alert"
            kid.send_json({"id": child["id"], "func": "sos", "data": {}})
            assert parent.receive_json()["func"] == "sos_alert"
            # Real command push, independent of heartbeat.
            client.post("/commands", json={"child_id": child["id"], "kind": "lock", "data": {}})
            assert kid.receive_json()["func"] == "command"


def test_integration_lockout_and_logout_session_revocation(env):
    _, client, ctx, _, _ = env
    for _ in range(5):
        assert client.post("/auth/login", json={"username": "parent", "password": "wrong"}).status_code == 401
    assert client.post("/auth/login", json={"username": "parent", "password": PASSWORD}).status_code == 423
    assert client.post("/auth/logout", json={}).status_code == 200
    assert client.get("/auth/me").status_code == 401
    with ctx.db.session() as db:
        assert db.query(User).filter_by(username="parent").one().locked_until > time.time() + 890


def test_integration_child_view_own_data_only(env):
    app, client, _, child, _ = env
    assert client.post(f"/children/{child['id']}/account", json={"username": "child", "password": "child-test-pass"}).status_code == 201
    another = client.post("/children", json={"name": "Binh"}).json()
    with TestClient(app, base_url="http://testserver") as browser:
        res = browser.post("/auth/login", json={"username": "child", "password": "child-test-pass"})
        browser.headers["X-CSRF-Token"] = res.json()["csrf_token"]
        assert browser.get("/reports").status_code == 200
        assert browser.get("/audit").status_code == 200
        assert browser.get("/reports", params={"child_id": another["id"]}).status_code == 404
        assert browser.put(f"/policy/{child['id']}", json=PolicyInput().model_dump()).status_code == 403


def test_integration_site_update_versions_and_audit(env):
    _, client, _, child, device = env
    version = client.get("/policy", headers=device_headers(device)).json()["policy"]["version"]
    row = client.post("/restricted-sites", json={"child_id": child["id"], "domain": "blocked.example", "category": "age_restricted"}).json()
    signed = client.get("/policy", headers=device_headers(device)).json()
    assert signed["policy"]["version"] == version + 1
    assert "blocked.example" in signed["policy"]["restricted_sites"]
    assert client.delete(f"/restricted-sites/{row['id']}").status_code == 200
    audit = client.get("/audit", params={"child_id": child["id"]}).json()
    assert {"actor", "ts", "ip", "old", "new"} <= audit[0].keys()


def test_integration_retention_and_secure_default(tmp_path):
    key = base64.b64encode(os.urandom(32)).decode()
    app = create_app(database_url=f"sqlite:///{tmp_path / 'secure.db'}", master_key=key, lab=False)
    with TestClient(app, base_url="http://testserver") as client:
        assert client.get("/health").status_code == 400
    secure = create_app(database_url=f"sqlite:///{tmp_path / 'https.db'}", master_key=key, lab=False)
    with secure.state.ctx.db.session() as db:
        db.add(User(username="parent", password=password_hash(PASSWORD), role="parent"))
    with TestClient(secure, base_url="https://testserver") as client:
        response = client.post("/auth/login", json={"username": "parent", "password": PASSWORD})
        assert "Secure" in response.headers["set-cookie"] and "HttpOnly" in response.headers["set-cookie"]


def test_integration_session_reload_preserves_csrf(env):
    _, client, _, _, _ = env
    first = client.get('/auth/me').json()
    second = client.get('/auth/me').json()
    assert first['csrf_token'] == second['csrf_token'] == client.headers['x-csrf-token']
    assert client.post('/children', headers={'X-CSRF-Token': second['csrf_token']}, json={'name':'Reload test'}).status_code == 201


def test_integration_no_cross_origin_writes(env):
    _, client, _, _, _ = env
    assert client.post('/children', headers={'Origin':'https://evil.example'}, json={'name':'Bad'}).status_code == 403


def test_integration_stale_day_heartbeat_does_not_consume_today(env):
    _, client, _, _, device = env
    beat = client.post('/heartbeat', headers=device_headers(device), json={'policy_version':1,'used_sec':7200,'usage_date':'2020-01-01'})
    assert beat.status_code == 200
    assert beat.json()['total_used_sec'] == 0


def test_integration_retention_actually_deletes_expired_rows(env):
    _, _, ctx, child, device = env
    from server.db import ActivityEvent, Message, Receipt
    cutoff = time.time() - 91 * 86400
    with ctx.db.session() as db:
        db.add(ActivityEvent(ts=ctx.iso(cutoff),device_id=device['device_id'],child_id=child['id'],type='app_stop',subject=ctx.cipher.encrypt('old.exe'),duration_sec=99,policy_id=1))
        db.add(Message(parent_id=1,child_id=child['id'],sender_id=0,text=ctx.cipher.encrypt('old message'),created=cutoff))
        db.add(Receipt(device_id=device['device_id'],batch_id='old-batch',payload_hash='hash',created=cutoff))
    ctx.db.cleanup(time.time())
    with ctx.db.session() as db:
        assert db.query(ActivityEvent).count() == 0
        assert db.query(Message).count() == 0
        assert db.query(Receipt).count() == 0


def test_integration_legitimate_uninstall_requires_owning_parent(env):
    _, client, ctx, child, device = env
    route = f"/devices/{device['device_id']}/uninstall"
    assert client.post(route, headers=device_headers(device), json={'username':'other','password':PASSWORD}).status_code == 401
    assert client.post(route, headers=device_headers(device), json={'username':'parent','password':PASSWORD}).status_code == 200
    assert client.get('/policy',headers=device_headers(device)).status_code == 401
    with ctx.db.session() as db:
        assert db.query(Audit).filter_by(child_id=child['id'],action='legitimate_uninstall').count() == 1


def test_integration_purge_survives_ninety_day_retention(env):
    _, client, ctx, child, device = env
    client.delete(f"/children/{child['id']}/data")
    from server.db import Command
    with ctx.db.session() as db:
        db.query(Command).filter_by(kind='purge').update({'created': time.time() - 100 * 86400})
    ctx.db.cleanup(time.time())
    beat = client.post('/heartbeat', headers=device_headers(device), json={'policy_version':1,'used_sec':0}).json()
    assert any(command['kind'] == 'purge' for command in beat['commands'])


def test_integration_revoked_cache_erasure_not_falsely_complete(env):
    _, client, ctx, child, device = env
    client.post(f"/devices/{device['device_id']}/revoke")
    result = client.delete(f"/children/{child['id']}/data").json()
    assert result['status'] == 'purge_pending'
    assert result['pending_devices'] == 1
    assert result['revoked_devices_require_local_erasure'] == 1
    with ctx.db.session() as db:
        assert db.get(Device, device['device_id']).purge_pending is True


def test_integration_concurrent_refresh_only_one_success(env):
    app, client, _, _, device = env
    from concurrent.futures import ThreadPoolExecutor
    def attempt():
        with TestClient(app, base_url='http://testserver') as browser:
            return browser.post('/auth/refresh', json={'device_id':device['device_id'],'refresh_token':device['refresh_token']}).status_code
    with ThreadPoolExecutor(max_workers=2) as pool:
        codes = list(pool.map(lambda _: attempt(), range(2)))
    assert sorted(codes) == [200, 401]


def test_integration_chunked_request_size_is_bounded(env):
    _, client, _, _, _ = env
    response = client.post('/auth/login', content=iter([b' ' * 600000, b' ' * 600000]), headers={'Content-Type':'application/json'})
    assert response.status_code == 413


def test_integration_purge_command_and_deletion_roll_back_together(env, monkeypatch):
    _, client, ctx, child, device = env
    assert batch(client, device).status_code == 200
    def fail(*args, **kwargs):
        raise RuntimeError('simulated command-queue failure')
    monkeypatch.setattr(ctx, 'queue_commands', fail)
    with pytest.raises(RuntimeError, match='simulated'):
        client.delete(f"/children/{child['id']}/data")
    assert client.get('/reports', params={'child_id':child['id']}).json()['total_today_sec'] == 60
    with ctx.db.session() as db:
        assert db.get(Device, device['device_id']).purge_pending is False


def test_integration_concurrent_event_upload_cannot_restore_purged_data(env, monkeypatch):
    _, client, ctx, child, device = env
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    entered, release = Event(), Event()
    original = ctx.cipher.encrypt
    def paused_encrypt(value):
        if value == 'race.exe':
            entered.set()
            assert release.wait(3)
        return original(value)
    monkeypatch.setattr(ctx.cipher, 'encrypt', paused_encrypt)
    with ThreadPoolExecutor(max_workers=2) as pool:
        upload = pool.submit(batch, client, device, [event(device, subject='race.exe')])
        assert entered.wait(3)
        deletion = pool.submit(client.delete, f"/children/{child['id']}/data")
        time.sleep(.05)
        release.set()
        assert upload.result().status_code == 200
        assert deletion.result().status_code == 200
    assert client.get('/reports', params={'child_id':child['id']}).json()['total_today_sec'] == 0
    with ctx.db.session() as db:
        assert db.query(ActivityEvent).count() == 0


def test_unit_dead_websocket_does_not_abort_family_delivery():
    import asyncio
    from fastapi import WebSocketDisconnect
    from server.handlers import Hub, Peer
    class Socket:
        def __init__(self, dead=False):
            self.dead, self.received = dead, []
        async def send_json(self, frame):
            if self.dead:
                raise WebSocketDisconnect()
            self.received.append(frame)
    hub = Hub()
    dead, live, outsider = Socket(True), Socket(), Socket()
    hub.add(Peer(dead, 1, 'parent'))
    hub.add(Peer(live, 1, 'parent'))
    hub.add(Peer(outsider, 2, 'parent'))
    count = asyncio.run(hub.family(1, 1, 'sos_alert', {}, parents_only=True))
    assert count == 1 and len(live.received) == 1 and not outsider.received
    assert id(dead) not in hub.peers


def test_integration_single_vm_clock_rollback_keeps_heartbeat_and_accepts_clock_adjustment(env, monkeypatch):
    _, client, ctx, child, device = env
    real_now = time.time()
    monkeypatch.setattr('server.server.time.time', lambda: real_now - 10800)
    beat = client.post('/heartbeat', headers=device_headers(device), json={'policy_version': 1, 'used_sec': 10})
    assert beat.status_code == 200
    assert datetime.fromisoformat(beat.json()['server_time']).timestamp() >= real_now - 5
    ev = event(device, ts=datetime.fromtimestamp(real_now, timezone.utc).isoformat(),
               type='quota_warning', subject='clock_adjustment', duration_sec=0)
    assert batch(client, device, [ev]).status_code == 200
