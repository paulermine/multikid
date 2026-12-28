"""MultiKid FastAPI server. Run one worker: the live WebSocket registry is local."""
import asyncio
import base64
import csv
import io
import json
import os
import secrets
import time
import uuid
from collections import Counter, defaultdict, deque
from contextlib import asynccontextmanager, suppress
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text, update
from sqlalchemy.exc import IntegrityError

from .db import (ActivityEvent, Audit, Child, Command, Database, Device, Enrollment,
                 ExtraRequest, LoginSession, Message, Policy, Receipt, RestrictedSite, User)
from .handlers import Hub, Peer, dispatch
from .schemas import (ChildAccount, ChildCreate, CommandInput, Enroll, EnrollCode, EventBatch,
                      Heartbeat, Login, PolicyInput, Refresh, Resolve, SiteInput, registrable)
from .security import Cipher, canonical, digest, password_hash, password_verify, sign_policy, token

ROOT = Path(__file__).resolve().parent.parent
UTC = timezone.utc
LOCAL = ZoneInfo("Asia/Ho_Chi_Minh")


class RateLimiter:
    def __init__(self):
        self.windows = defaultdict(deque)

    def check(self, key, limit=120, period=60):
        now = time.monotonic()
        times = self.windows[key]
        while times and times[0] <= now - period:
            times.popleft()
        if len(times) >= limit:
            raise HTTPException(429, "Too many requests; try again later")
        times.append(now)
        if len(self.windows) > 10000:
            for name in list(self.windows):
                values = self.windows[name]
                if not values or values[-1] <= now - 900:
                    self.windows.pop(name, None)


class Context:
    def __init__(self, db, cipher):
        self.db, self.cipher, self.hub = db, cipher, Hub()
        self.limiter = RateLimiter()
        self._wall0 = time.time()
        self._mono0 = time.monotonic()

    def monotonic_utc(self):
        return max(time.time(), self._wall0 + max(0.0, time.monotonic() - self._mono0))

    @staticmethod
    def iso(ts):
        return datetime.fromtimestamp(ts, UTC).isoformat()

    @staticmethod
    def owned(db, parent_id, child_id):
        row = db.query(Child).filter_by(id=child_id, parent_id=parent_id).first()
        if not row:
            raise HTTPException(404, "Child not found")
        return row

    def audit(self, db, parent_id, child_id, actor, ip, action, old, new):
        db.add(Audit(parent_id=parent_id, child_id=child_id, actor=str(actor), ts=time.time(), ip=ip,
                     action=action, old=self.cipher.encrypt(json.dumps(old, ensure_ascii=False)),
                     new=self.cipher.encrypt(json.dumps(new, ensure_ascii=False))))

    def default_policy(self):
        value = PolicyInput().model_dump()
        path = ROOT / "data/categories.csv"
        if path.exists():
            with path.open(encoding="utf-8-sig") as stream:
                value["restricted_sites"] = sorted({row["domain"] for row in csv.DictReader(stream) if row.get("default_action") == "block"})
        return value

    def policy(self, db, child):
        row = db.get(Policy, child.id)
        value = json.loads(row.payload)
        global_sites = db.query(RestrictedSite).filter(RestrictedSite.parent_id == child.parent_id,
                                                      (RestrictedSite.child_id == child.id) | (RestrictedSite.child_id.is_(None)))
        value["restricted_sites"] = sorted(set(value["restricted_sites"]) | {s.domain for s in global_sites})
        return {**value, "child_id": child.id, "version": row.version}

    def signed(self, db, child, device=None):
        value = self.policy(db, child)
        # Parent preview uses an isolated ephemeral key; only devices validate signed cache.
        key = self.cipher.decrypt(device.policy_key) if device else base64.b64encode(os.urandom(32)).decode()
        return {"policy": value, "signature": sign_policy(value, key)}

    def session_identity(self, raw):
        with self.db.session() as db:
            session = db.get(LoginSession, digest(raw or ""))
            if not session or session.expires <= time.time():
                raise HTTPException(401, "Please sign in")
            user = db.get(User, session.user_id)
            if not user:
                raise HTTPException(401, "Please sign in")
            child = db.get(Child, user.child_id) if user.role == "child-view" else None
            return {"id": child.parent_id if child else user.id, "user_id": user.id, "role": user.role, "username": user.username,
                    "child_id": user.child_id, "csrf_hash": session.csrf_hash,
                    "csrf_token": self.cipher.decrypt(session.csrf_encrypted), "session_hash": session.token_hash}

    def device_identity(self, raw):
        with self.db.session() as db:
            device = db.query(Device).filter_by(access_hash=digest(raw or ""), revoked=False).first()
            if not device or device.access_expires <= time.time():
                raise HTTPException(401, "Invalid or expired device token")
            child = db.get(Child, device.child_id)
            return {"id": child.parent_id, "role": "kid", "child_id": child.id,
                    "device_id": device.id, "token_hash": device.access_hash}

    def identity(self, request, write=False, parent=False):
        auth = request.headers.get("authorization", "")
        if auth.startswith("Bearer "):
            identity = self.device_identity(auth[7:])
        else:
            identity = self.session_identity(request.cookies.get("multikid_session"))
            if write and digest(request.headers.get("x-csrf-token", "")) != identity["csrf_hash"]:
                raise HTTPException(403, "Invalid CSRF token")
        if parent and identity["role"] not in {"parent", "admin"}:
            raise HTTPException(403, "Parent access required")
        return identity

    def child_scope(self, db, identity, child_id):
        if identity["role"] in {"kid", "child-view"}:
            if child_id is not None and child_id != identity["child_id"]:
                raise HTTPException(404, "Child not found")
            child_id = identity["child_id"]
        if child_id is not None:
            self.owned(db, identity["id"], child_id)
        return child_id

    def kids(self, parent_id):
        now = time.time()
        result = []
        with self.db.session() as db:
            for child in db.query(Child).filter_by(parent_id=parent_id).order_by(Child.id):
                devices = db.query(Device).filter_by(child_id=child.id, revoked=False).all()
                active = next((v for k, v in self.hub.activity.items() if v["child_id"] == child.id), {})
                online = any(now - d.last_seen <= 90 for d in devices) or any(p.child_id == child.id for p in self.hub.peers.values())
                used = sum(d.used_sec for d in devices if d.used_date == datetime.now(LOCAL).date().isoformat())
                result.append({"id": child.id, "name": self.cipher.decrypt(child.name), "online": online,
                               "status": child.status, "activity": active.get("app", ""),
                               "domain": active.get("domain", ""), "used_sec": used})
        return result

    def sites(self, parent_id):
        with self.db.session() as db:
            return [{"id": s.id, "child_id": s.child_id, "domain": s.domain, "category": s.category}
                    for s in db.query(RestrictedSite).filter_by(parent_id=parent_id).order_by(RestrictedSite.id)]

    def save_site(self, parent_id, body, ip, site_id=None):
        with self.db.session() as db:
            if body.child_id:
                self.owned(db, parent_id, body.child_id)
            affected = [c.id for c in db.query(Child).filter_by(parent_id=parent_id)]
            old = None
            if site_id:
                row = db.query(RestrictedSite).filter_by(id=site_id, parent_id=parent_id).first()
                if not row:
                    raise HTTPException(404, "Rule not found")
                old = {"domain": row.domain, "child_id": row.child_id, "category": row.category}
                for k, v in body.model_dump().items():
                    setattr(row, k, v)
            else:
                row = RestrictedSite(parent_id=parent_id, **body.model_dump())
                db.add(row)
            db.flush()
            for child_id in affected:
                db.get(Policy, child_id).version += 1
            self.audit(db, parent_id, body.child_id, parent_id, ip, "restricted_site", old, body.model_dump())
            return {"id": row.id, **body.model_dump(), "affected": affected}

    async def notify_policy(self, parent_id, child_ids):
        for child_id in child_ids:
            with self.db.session() as db:
                child = self.owned(db, parent_id, child_id)
                value = self.policy(db, child)
            await self.hub.family(parent_id, -1, "policy_changed", {"child_id": child_id, "version": value["version"]}, parents_only=True)
            await self.hub.family(parent_id, -1, "policy_changed", {"child_id": child_id, "version": value["version"]}, child_ids=[child_id])
            await self.hub.family(parent_id, -1, "sync_restricted_sites", {"sites": value["restricted_sites"]}, child_ids=[child_id])

    def queue_commands(self, db, parent_id, child_id, kind, data, ip):
        """Queue inside the caller's transaction; only notify after commit."""
        rows = []
        self.owned(db, parent_id, child_id)
        devices = db.query(Device).filter_by(child_id=child_id)
        if kind != "purge":
            devices = devices.filter_by(revoked=False)
        for device in devices:
            command = Command(id=str(uuid.uuid4()), device_id=device.id, kind=kind,
                              data=json.dumps(data), created=time.time())
            db.add(command)
            rows.append((device.id, {"id": command.id, "kind": kind, "data": data}))
        if kind != "purge":
            self.audit(db, parent_id, child_id, parent_id, ip, "command:" + kind, None, data)
        return rows

    async def push_commands(self, rows):
        await asyncio.gather(*(self.hub.device_command(device_id, command) for device_id, command in rows))

    async def commands(self, parent_id, child_id, kind, data, ip):
        with self.db.session() as db:
            rows = self.queue_commands(db, parent_id, child_id, kind, data, ip)
        await self.push_commands(rows)
        return {"queued": len(rows), "commands": [c for _, c in rows]}

    def reports(self, parent_id, child_id=None, days=7):
        local_today = datetime.now(LOCAL).date()
        begin = local_today - timedelta(days=days - 1)
        daily = {str(begin + timedelta(days=i)): 0.0 for i in range(days)}
        apps, domains, blocked = Counter(), Counter(), 0
        with self.db.session() as db:
            if child_id is not None:
                self.owned(db, parent_id, child_id)
            query = db.query(ActivityEvent).join(Child, ActivityEvent.child_id == Child.id).filter(Child.parent_id == parent_id)
            if child_id is not None:
                query = query.filter(ActivityEvent.child_id == child_id)
            begin_iso = datetime.combine(begin, datetime.min.time(), LOCAL).astimezone(UTC).isoformat()
            query = query.filter(ActivityEvent.ts >= begin_iso)
            for item in query:
                day = datetime.fromisoformat(item.ts).astimezone(LOCAL).date().isoformat()
                if day not in daily:
                    continue
                subject = self.cipher.decrypt(item.subject)
                if item.type == "app_stop":
                    daily[day] += item.duration_sec
                    apps[subject] += item.duration_sec
                elif item.type == "domain_query":
                    domains[subject] += 1
                elif item.type in {"blocked_app", "blocked_domain"}:
                    blocked += 1
        return {"daily": [{"date": k, "duration_sec": v} for k, v in daily.items()],
                "top_apps": [{"subject": k, "duration_sec": v} for k, v in apps.most_common(10)],
                "top_domains": [{"subject": k, "count": v} for k, v in domains.most_common(10)],
                "blocked_count": blocked, "total_today_sec": daily[str(local_today)],
                "total_week_sec": sum(daily.values())}

    def audits(self, parent_id, child_id=None, limit=100, offset=0):
        with self.db.session() as db:
            if child_id is not None:
                self.owned(db, parent_id, child_id)
            query = db.query(Audit).filter_by(parent_id=parent_id)
            if child_id is not None:
                query = query.filter((Audit.child_id == child_id) | (Audit.child_id.is_(None)))
            return [{"id": a.id, "actor": a.actor, "ts": self.iso(a.ts), "ip": a.ip, "action": a.action,
                     "old": json.loads(self.cipher.decrypt(a.old)), "new": json.loads(self.cipher.decrypt(a.new))}
                    for a in query.order_by(Audit.id.desc()).offset(offset).limit(limit)]


def create_app(*, database_url=None, master_key=None, lab=None):
    master_key = master_key or os.environ.get("MULTIKID_MASTER_KEY")
    if not master_key:
        raise RuntimeError("Set MULTIKID_MASTER_KEY to base64 of 32 random bytes; see README")
    lab = os.environ.get("MULTIKID_LAB_HTTP") == "1" if lab is None else lab
    ctx = Context(Database(database_url or os.environ.get("MULTIKID_DATABASE_URL", "sqlite:///./multikid.db")), Cipher(master_key))

    @asynccontextmanager
    async def lifespan(app):
        async def retention():
            while True:
                ctx.db.cleanup(time.time())
                await asyncio.sleep(3600)
        worker = asyncio.create_task(retention())
        yield
        worker.cancel()
        with suppress(asyncio.CancelledError):
            await worker
        ctx.db.engine.dispose()

    app = FastAPI(title="MultiKid DoAn01", version="1.0.0", lifespan=lifespan)
    app.state.ctx = ctx

    @app.middleware("http")
    async def guard(request, call_next):
        if not lab and request.url.scheme != "https":
            return JSONResponse({"detail": "HTTPS is required"}, status_code=400)
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            origin = request.headers.get("origin")
            if origin and origin.rstrip("/") != str(request.base_url).rstrip("/"):
                return JSONResponse({"detail": "Cross-origin writes are prohibited"}, status_code=403)
        length = request.headers.get("content-length", "0")
        if not length.isdigit() or int(length) > 1024 * 1024:
            return JSONResponse({"detail": "Request too large"}, status_code=413)
        # Bound the bytes actually received as well: chunked requests have no
        # Content-Length and must not bypass the limit before JSON parsing.
        chunks, size = [], 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > 1024 * 1024:
                return JSONResponse({"detail": "Request too large"}, status_code=413)
            chunks.append(chunk)
        request._body = b"".join(chunks)
        try:
            ctx.limiter.check((request.client.host if request.client else "unknown", "http"), limit=1000)
        except HTTPException as exc:
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        # Original UI uses inline onclick handlers, removed by integrated dashboard where possible.
        response.headers["Content-Security-Policy"] = "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'"
        if not lab:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    def ip(request):
        return request.client.host if request.client else "unknown"

    def pagination(limit, offset):
        if not 1 <= limit <= 200 or offset < 0:
            raise HTTPException(422, "limit must be 1–200 and offset nonnegative")

    @app.get("/health")
    def health():
        return {"status": "ok", "protocol_version": 1}

    @app.post("/auth/login")
    def login(body: Login, request: Request, response: Response):
        ctx.limiter.check((ip(request), "login"), 20, 900)
        now = time.time()
        with ctx.db.session() as db:
            db.execute(text("BEGIN IMMEDIATE"))
            user = db.query(User).filter_by(username=body.username).first()
            if user and user.locked_until > now:
                raise HTTPException(423, "Account locked for 15 minutes")
            if not user or not password_verify(body.password, user.password):
                if user:
                    user.failed += 1
                    if user.failed >= 5:
                        user.locked_until = now + 900
                        user.failed = 0
                    db.commit()  # Failure counters survive HTTPException rollback.
                raise HTTPException(401, "Invalid username or password")
            user.failed, user.locked_until = 0, 0
            raw, csrf = token(), token()
            db.add(LoginSession(token_hash=digest(raw), user_id=user.id, csrf_hash=digest(csrf), csrf_encrypted=ctx.cipher.encrypt(csrf), expires=now + 43200))
            response.set_cookie("multikid_session", raw, httponly=True, secure=not lab, samesite="lax", max_age=43200)
            return {"csrf_token": csrf, "role": user.role, "parent_id": user.id, "child_id": user.child_id}

    @app.get("/auth/me")
    def me(request: Request):
        ident = ctx.identity(request)
        return {"username": ident.get("username"), "role": ident["role"], "parent_id": ident["id"],
                "child_id": ident.get("child_id"), "csrf_token": ident.get("csrf_token")}

    @app.post("/auth/logout")
    async def logout(request: Request, response: Response):
        ident = ctx.identity(request, write=True)
        if ident["role"] == "kid":
            raise HTTPException(403, "Browser session required")
        with ctx.db.session() as db:
            db.query(LoginSession).filter_by(token_hash=ident["session_hash"]).delete()
        response.delete_cookie("multikid_session", secure=not lab, httponly=True, samesite="lax")
        for peer in list(ctx.hub.peers.values()):
            if peer.session_hash == ident["session_hash"]:
                ctx.hub.remove(peer)
                await peer.socket.close(code=1008)
        return {"ok": True}

    @app.get("/children")
    def children(request: Request):
        ident = ctx.identity(request, parent=True)
        return ctx.kids(ident["id"])

    @app.post("/children", status_code=201)
    def child_create(body: ChildCreate, request: Request):
        ident = ctx.identity(request, write=True, parent=True)
        with ctx.db.session() as db:
            child = Child(parent_id=ident["id"], name=ctx.cipher.encrypt(body.name.strip()))
            db.add(child)
            db.flush()
            db.add(Policy(child_id=child.id, version=1, payload=json.dumps(ctx.default_policy())))
            ctx.audit(db, ident["id"], child.id, ident["id"], ip(request), "child_created", None, {"name": body.name})
            return {"id": child.id, "name": body.name}

    @app.post("/children/{child_id}/account", status_code=201)
    def child_account(child_id: int, body: ChildAccount, request: Request):
        ident = ctx.identity(request, write=True, parent=True)
        with ctx.db.session() as db:
            ctx.owned(db, ident["id"], child_id)
            if db.query(User).filter_by(username=body.username).first():
                raise HTTPException(409, "Username already exists")
            db.add(User(username=body.username, password=password_hash(body.password), role="child-view", child_id=child_id))
            ctx.audit(db, ident["id"], child_id, ident["id"], ip(request), "child_view_account_created", None, {"username": body.username})
        return {"ok": True}

    @app.post("/enroll/code")
    def enrollment_code(body: EnrollCode, request: Request):
        ident = ctx.identity(request, write=True, parent=True)
        code = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(8))
        with ctx.db.session() as db:
            ctx.owned(db, ident["id"], body.child_id)
            db.add(Enrollment(code_hash=digest(code), child_id=body.child_id, expires=time.time() + 600))
            ctx.audit(db, ident["id"], body.child_id, ident["id"], ip(request), "parent_consent_enrollment", None, {"expires_sec": 600})
        return {"code": code, "expires_at": ctx.iso(time.time() + 600)}

    def issue_tokens(device):
        access, refresh = token(), token()
        device.access_hash, device.refresh_hash = digest(access), digest(refresh)
        device.access_expires, device.refresh_expires = time.time() + 900, time.time() + 30 * 86400
        return {"device_id": device.id, "child_id": device.child_id, "access_token": access, "refresh_token": refresh,
                "policy_key": ctx.cipher.decrypt(device.policy_key), "server_time": ctx.iso(time.time()), "expires_in": 900}

    @app.post("/enroll")
    def enroll(body: Enroll, request: Request):
        ctx.limiter.check((ip(request), "enroll"), 10, 600)
        with ctx.db.session() as db:
            # Atomic single-use claim prevents concurrent enrollments with the same code.
            claimed = db.execute(update(Enrollment).where(Enrollment.code_hash == digest(body.code), Enrollment.used.is_(False), Enrollment.expires > time.time()).values(used=True))
            if claimed.rowcount != 1:
                raise HTTPException(400, "Invalid, expired or used enrollment code")
            entry = db.get(Enrollment, digest(body.code))
            device = Device(id=str(uuid.uuid4()), child_id=entry.child_id, fingerprint_hash=digest(body.fingerprint),
                            policy_key=ctx.cipher.encrypt(base64.b64encode(os.urandom(32)).decode()))
            result = issue_tokens(device)
            db.add(device)
            child = db.get(Child, entry.child_id)
            ctx.audit(db, child.parent_id, entry.child_id, device.id, ip(request), "device_enrolled", None, {"device_id": device.id})
            return result

    @app.post("/auth/refresh")
    def refresh(body: Refresh, request: Request):
        ctx.limiter.check((ip(request), "refresh"), 30, 60)
        with ctx.db.session() as db:
            device = db.get(Device, body.device_id)
            if not device:
                raise HTTPException(401, "Invalid refresh token")
            # Atomically consume the current secret before issuing its replacement.
            # Concurrent requests cannot both rotate the same refresh token.
            claimed = db.execute(update(Device).where(
                Device.id == body.device_id, Device.revoked.is_(False),
                Device.refresh_hash == digest(body.refresh_token), Device.refresh_expires > time.time()
            ).values(refresh_hash=digest(token())).execution_options(synchronize_session=False))
            if claimed.rowcount != 1:
                raise HTTPException(401, "Invalid refresh token")
            return issue_tokens(device)

    @app.get("/devices")
    def devices(request: Request):
        ident = ctx.identity(request, parent=True)
        with ctx.db.session() as db:
            return [{"id": d.id, "child_id": d.child_id, "revoked": d.revoked, "purge_pending": d.purge_pending, "last_seen": d.last_seen}
                    for d in db.query(Device).join(Child).filter(Child.parent_id == ident["id"]).limit(200)]

    @app.post("/devices/{device_id}/revoke")
    async def revoke(device_id: str, request: Request):
        ident = ctx.identity(request, write=True, parent=True)
        with ctx.db.session() as db:
            device = db.query(Device).join(Child).filter(Device.id == device_id, Child.parent_id == ident["id"]).first()
            if not device:
                raise HTTPException(404, "Device not found")
            device.revoked = True
            ctx.audit(db, ident["id"], device.child_id, ident["id"], ip(request), "device_revoked", {"revoked": False}, {"revoked": True})
        for peer in list(ctx.hub.peers.values()):
            if peer.device_id == device_id:
                ctx.hub.remove(peer)
                await peer.socket.close(code=1008)
        return {"ok": True}

    @app.post("/devices/{device_id}/uninstall")
    async def uninstall(device_id: str, body: Login, request: Request):
        ident = ctx.identity(request, write=True)
        if ident["role"] != "kid" or ident["device_id"] != device_id:
            raise HTTPException(403, "Matching device authentication required")
        ctx.limiter.check((ip(request), "uninstall"), 10, 900)
        with ctx.db.session() as db:
            db.execute(text("BEGIN IMMEDIATE"))
            parent = db.query(User).filter_by(id=ident["id"], username=body.username).first()
            if parent and parent.locked_until > time.time():
                raise HTTPException(423, "Parent account temporarily locked")
            if not parent or not password_verify(body.password, parent.password):
                if parent:
                    parent.failed += 1
                    if parent.failed >= 5:
                        parent.failed, parent.locked_until = 0, time.time() + 900
                    db.commit()
                raise HTTPException(401, "Parent password required")
            parent.failed = 0
            db.get(Device, device_id).revoked = True
            ctx.audit(db, ident["id"], ident["child_id"], ident["id"], ip(request), "legitimate_uninstall", None, {"device_id": device_id})
        for peer in list(ctx.hub.peers.values()):
            if peer.device_id == device_id:
                ctx.hub.remove(peer)
                await peer.socket.close(code=1008)
        return {"ok": True}

    @app.get("/policy")
    def get_policy(request: Request, child_id: int | None = None):
        ident = ctx.identity(request)
        with ctx.db.session() as db:
            cid = ctx.child_scope(db, ident, child_id)
            if cid is None:
                raise HTTPException(422, "child_id is required")
            child = ctx.owned(db, ident["id"], cid)
            signed = ctx.signed(db, child, db.get(Device, ident["device_id"]) if ident["role"] == "kid" else None)
            if ident["role"] == "kid":
                ctx.hub.device_policy_version[ident["device_id"]] = signed["policy"]["version"]
            return signed

    @app.put("/policy/{child_id}")
    async def put_policy(child_id: int, body: PolicyInput, request: Request):
        ident = ctx.identity(request, write=True, parent=True)
        with ctx.db.session() as db:
            child = ctx.owned(db, ident["id"], child_id)
            row = db.get(Policy, child_id)
            old = json.loads(row.payload)
            row.payload, row.version = json.dumps(body.model_dump()), row.version + 1
            ctx.audit(db, ident["id"], child_id, ident["id"], ip(request), "policy_updated", old, body.model_dump())
            result = ctx.signed(db, child)
        await ctx.notify_policy(ident["id"], [child_id])
        return result

    @app.get("/categories")
    def categories():
        path = ROOT / "data/categories.csv"
        if not path.exists():
            return []
        with path.open(encoding="utf-8-sig") as stream:
            return list(csv.DictReader(stream))

    @app.get("/restricted-sites")
    def sites(request: Request):
        ident = ctx.identity(request, parent=True)
        return ctx.sites(ident["id"])

    @app.post("/restricted-sites", status_code=201)
    async def site_add(body: SiteInput, request: Request):
        ident = ctx.identity(request, write=True, parent=True)
        result = ctx.save_site(ident["id"], body, ip(request))
        await ctx.notify_policy(ident["id"], result.pop("affected"))
        return result

    @app.put("/restricted-sites/{site_id}")
    async def site_edit(site_id: int, body: SiteInput, request: Request):
        ident = ctx.identity(request, write=True, parent=True)
        result = ctx.save_site(ident["id"], body, ip(request), site_id)
        await ctx.notify_policy(ident["id"], result.pop("affected"))
        return result

    @app.delete("/restricted-sites/{site_id}")
    async def site_delete(site_id: int, request: Request):
        ident = ctx.identity(request, write=True, parent=True)
        with ctx.db.session() as db:
            site = db.query(RestrictedSite).filter_by(id=site_id, parent_id=ident["id"]).first()
            if not site:
                raise HTTPException(404, "Rule not found")
            affected = [c.id for c in db.query(Child).filter_by(parent_id=ident["id"])]
            ctx.audit(db, ident["id"], site.child_id, ident["id"], ip(request), "restricted_site_deleted", {"domain": site.domain}, None)
            db.delete(site)
            for cid in affected:
                db.get(Policy, cid).version += 1
        await ctx.notify_policy(ident["id"], affected)
        return {"ok": True}

    @app.post("/heartbeat")
    def heartbeat(body: Heartbeat, request: Request):
        ident = ctx.identity(request, write=True)
        if ident["role"] != "kid":
            raise HTTPException(403, "Device access required")
        now_utc = ctx.monotonic_utc()
        today = datetime.fromtimestamp(now_utc, LOCAL).date().isoformat()
        with ctx.db.session() as db:
            device = db.get(Device, ident["device_id"])
            device.last_seen = time.time() if body.ui_visible else 0
            if body.usage_date is None or body.usage_date.isoformat() == today:
                device.used_sec = max(device.used_sec, body.used_sec) if device.used_date == today else body.used_sec
                device.used_date = today
            commands = [{"id": c.id, "kind": c.kind, "data": json.loads(c.data)} for c in db.query(Command).filter_by(device_id=device.id, acknowledged=False).order_by(Command.created).limit(200)]
            total = sum(d.used_sec for d in db.query(Device).filter_by(child_id=device.child_id, revoked=False, used_date=today))
            ctx.hub.device_policy_version[device.id] = max(ctx.hub.device_policy_version.get(device.id, 0), body.policy_version)
            return {"server_time": ctx.iso(now_utc), "policy_version": db.get(Policy, device.child_id).version,
                    "commands": commands, "total_used_sec": total}

    @app.get("/devices/{device_id}/status")
    def device_status(device_id: str, request: Request):
        ident = ctx.identity(request, parent=True)
        with ctx.db.session() as db:
            device = db.query(Device).join(Child).filter(Device.id == device_id, Child.parent_id == ident["id"]).first()
            if not device:
                raise HTTPException(404, "Device not found")
            return {"id": device.id, "child_id": device.child_id, "revoked": device.revoked,
                    "last_seen": device.last_seen, "policy_version": ctx.hub.device_policy_version.get(device.id, 0)}

    @app.get("/commands/{command_id}")
    def command_status(command_id: str, request: Request):
        ident = ctx.identity(request, parent=True)
        with ctx.db.session() as db:
            row = (db.query(Command).join(Device, Command.device_id == Device.id)
                   .join(Child, Device.child_id == Child.id)
                   .filter(Command.id == command_id, Child.parent_id == ident["id"]).first())
            if not row:
                raise HTTPException(404, "Command not found")
            return {"id": row.id, "device_id": row.device_id, "kind": row.kind, "acknowledged": row.acknowledged}

    @app.post("/commands")
    async def command_create(body: CommandInput, request: Request):
        ident = ctx.identity(request, write=True, parent=True)
        data = {"seconds": body.data.get("seconds", 900)} if body.kind == "add_time" else {}
        return await ctx.commands(ident["id"], body.child_id, body.kind, data, ip(request))

    @app.post("/commands/{command_id}/ack")
    def acknowledge(command_id: str, request: Request):
        ident = ctx.identity(request, write=True)
        if ident["role"] != "kid":
            raise HTTPException(403, "Device access required")
        with ctx.db.session() as db:
            command = db.query(Command).filter_by(id=command_id, device_id=ident["device_id"]).first()
            if not command:
                raise HTTPException(404, "Command not found")
            command.acknowledged = True
            if command.kind == "purge":
                # Clear fence only when all purge commands on this device have been applied.
                db.flush()
                remaining = db.query(Command).filter_by(device_id=ident["device_id"], kind="purge", acknowledged=False).count()
                db.get(Device, ident["device_id"]).purge_pending = remaining > 0
        return {"ok": True}

    @app.post("/events")
    def event_batch(body: EventBatch, request: Request):
        ident = ctx.identity(request, write=True)
        if ident["role"] != "kid":
            raise HTTPException(403, "Device access required")
        payload_hash = digest(canonical(body.model_dump(mode="json")).decode())
        with ctx.db.session() as db:
            # Serialize against deletion BEFORE reading its cutoff/fence. Without
            # this, an in-flight batch could restore events after a concurrent purge.
            db.execute(text("BEGIN IMMEDIATE"))
            device = db.get(Device, ident["device_id"])
            if device.revoked or device.access_expires <= time.time():
                raise HTTPException(401, "Device access revoked or expired")
            child = db.get(Child, device.child_id)
            if device.purge_pending:
                raise HTTPException(409, "Apply and acknowledge pending purge before uploading events")
            old = db.get(Receipt, (device.id, body.batch_id))
            if old:
                if old.payload_hash != payload_hash:
                    raise HTTPException(409, "Idempotency key reused with different payload")
                return {"accepted": 0, "duplicate": True}
            now = time.time()
            now_upper = ctx.monotonic_utc()
            for item in body.events:
                if item.device_id != device.id or item.child_id != child.id:
                    raise HTTPException(403, "Event does not belong to authenticated device")
                timestamp = item.ts.timestamp()
                if timestamp <= child.deleted_before or timestamp < now - 90 * 86400 or timestamp > now_upper + 300:
                    raise HTTPException(422, "Event timestamp outside retention or deletion boundary")
                try:
                    subject = registrable(item.subject) if item.type in {"domain_query", "blocked_domain"} else item.subject
                except ValueError as exc:
                    raise HTTPException(422, f"Invalid domain subject: {exc}") from exc
                db.add(ActivityEvent(ts=item.ts.astimezone(UTC).isoformat(), device_id=device.id, child_id=child.id,
                                     type=item.type, subject=ctx.cipher.encrypt(subject), duration_sec=item.duration_sec, policy_id=item.policy_id))
            db.add(Receipt(device_id=device.id, batch_id=body.batch_id, payload_hash=payload_hash, created=now))
            try:
                db.flush()
            except IntegrityError as exc:
                raise HTTPException(409, "Batch conflict; retry the same payload") from exc
        return {"accepted": len(body.events), "duplicate": False}

    @app.get("/reports")
    def reports(request: Request, child_id: int | None = None, days: int = 7):
        ident = ctx.identity(request)
        if not 1 <= days <= 90:
            raise HTTPException(422, "days must be 1–90")
        with ctx.db.session() as db:
            cid = ctx.child_scope(db, ident, child_id)
        return ctx.reports(ident["id"], cid, days)

    @app.get("/reports/export")
    def export(request: Request, child_id: int | None = None):
        ident = ctx.identity(request)
        with ctx.db.session() as db:
            cid = ctx.child_scope(db, ident, child_id)
        report = ctx.reports(ident["id"], cid, 7)
        stream = io.StringIO()
        writer = csv.writer(stream)
        writer.writerow(["date", "duration_sec"])
        for row in report["daily"]:
            writer.writerow([row["date"], row["duration_sec"]])
        return Response(stream.getvalue(), media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="multikid-week.csv"'})

    @app.get("/audit")
    def audits(request: Request, child_id: int | None = None, limit: int = 100, offset: int = 0):
        pagination(limit, offset)
        ident = ctx.identity(request)
        with ctx.db.session() as db:
            cid = ctx.child_scope(db, ident, child_id)
        return ctx.audits(ident["id"], cid, limit, offset)

    @app.get("/messages")
    def messages(request: Request, child_id: int | None = None, limit: int = 100, offset: int = 0):
        pagination(limit, offset)
        ident = ctx.identity(request)
        with ctx.db.session() as db:
            cid = ctx.child_scope(db, ident, child_id)
            query = db.query(Message).filter_by(parent_id=ident["id"])
            if cid:
                query = query.filter_by(child_id=cid)
            return [{"id": m.id, "child_id": m.child_id, "sender_id": m.sender_id, "text": ctx.cipher.decrypt(m.text), "created_at": ctx.iso(m.created)}
                    for m in query.order_by(Message.id.desc()).offset(offset).limit(limit)]

    @app.post("/messages/sos")
    async def targeted_sos(request: Request):
        ident = ctx.identity(request, write=True, parent=True)
        try:
            body = await request.json()
        except ValueError as exc:
            raise HTTPException(422, "Expected a JSON object") from exc
        if not isinstance(body, dict):
            raise HTTPException(422, "Expected a JSON object")
        target = body.get("to")
        with ctx.db.session() as db:
            ids = [c.id for c in db.query(Child).filter_by(parent_id=ident["id"])]
        if target != "all":
            if not isinstance(target, list) or not target or any(type(x) is not int or x not in ids for x in target):
                raise HTTPException(422, "Select children in your family")
            ids = target
        return {"delivered": await ctx.hub.family(ident["id"], 0, "sos_alert", {}, child_ids=ids)}

    @app.get("/requests")
    def requests(request: Request, limit: int = 100, offset: int = 0):
        pagination(limit, offset)
        ident = ctx.identity(request, parent=True)
        with ctx.db.session() as db:
            return [{"id": r.id, "child_id": r.child_id, "created_at": ctx.iso(r.created), "status": r.status}
                    for r in db.query(ExtraRequest).join(Child).filter(Child.parent_id == ident["id"]).order_by(ExtraRequest.id.desc()).offset(offset).limit(limit)]

    @app.post("/requests/{request_id}/resolve")
    async def resolve(request_id: int, body: Resolve, request: Request):
        ident = ctx.identity(request, write=True, parent=True)
        with ctx.db.session() as db:
            db.execute(text("BEGIN IMMEDIATE"))
            row = db.query(ExtraRequest).join(Child).filter(ExtraRequest.id == request_id, Child.parent_id == ident["id"]).first()
            if not row:
                raise HTTPException(404, "Request not found")
            if row.status != "pending":
                raise HTTPException(409, "Request already resolved")
            status = "approved" if body.approved else "denied"
            claimed = db.execute(update(ExtraRequest).where(
                ExtraRequest.id == request_id, ExtraRequest.status == "pending"
            ).values(status=status).execution_options(synchronize_session=False))
            if claimed.rowcount != 1:
                raise HTTPException(409, "Request already resolved")
            child_id = row.child_id
            ctx.audit(db, ident["id"], child_id, ident["id"], ip(request), "request_resolved", {"status": "pending"}, {"status": status})
            rows = ctx.queue_commands(db, ident["id"], child_id, "add_time", {"seconds": body.seconds}, ip(request)) if body.approved else []
        await ctx.push_commands(rows)
        await ctx.hub.family(ident["id"], -1, "request_resolved", {"child_id": child_id, "approved": body.approved}, parents_only=True)
        await ctx.hub.family(ident["id"], -1, "request_resolved", {"child_id": child_id, "approved": body.approved}, child_ids=[child_id])
        return {"ok": True}

    @app.delete("/children/{child_id}/data")
    async def purge(child_id: int, request: Request):
        ident = ctx.identity(request, write=True, parent=True)
        with ctx.db.session() as db:
            db.execute(text("BEGIN IMMEDIATE"))
            child = ctx.owned(db, ident["id"], child_id)
            child.deleted_before = time.time()
            child.status = "online"
            ids = [d.id for d in db.query(Device).filter_by(child_id=child_id)]
            for cls in (ActivityEvent, Message, ExtraRequest, Audit):
                db.query(cls).filter(cls.child_id == child_id).delete()
            db.query(Receipt).filter(Receipt.device_id.in_(ids)).delete(synchronize_session=False)
            db.query(Command).filter(Command.device_id.in_(ids)).delete(synchronize_session=False)
            revoked_count = db.query(Device).filter_by(child_id=child_id, revoked=True).count()
            for d in db.query(Device).filter_by(child_id=child_id):
                d.purge_pending = True
                d.used_sec = 0
            rows = ctx.queue_commands(db, ident["id"], child_id, "purge", {"generation": str(uuid.uuid4())}, ip(request))
            ctx.audit(db, ident["id"], None, ident["id"], ip(request), "activity_erased", None, {"pending_devices": len(rows)})
        for key in list(ctx.hub.activity):
            if ctx.hub.activity[key]["child_id"] == child_id:
                ctx.hub.activity.pop(key)
        await ctx.push_commands(rows)
        return {"status": "purge_pending" if rows else "purged", "pending_devices": len(rows),
                "revoked_devices_require_local_erasure": revoked_count}

    @app.websocket("/ws")
    async def websocket(socket: WebSocket):
        if not lab and socket.url.scheme != "wss":
            await socket.close(code=1008)
            return
        origin = socket.headers.get("origin")
        expected = ("http" if socket.url.scheme == "ws" else "https") + "://" + socket.headers.get("host", "")
        if origin and origin.rstrip("/") != expected:
            await socket.close(code=1008)
            return
        await socket.accept()
        peer = None
        try:
            hello = await asyncio.wait_for(socket.receive_json(), timeout=10)
            if not isinstance(hello, dict) or hello.get("func") != "hello" or not isinstance(hello.get("data"), dict):
                raise ValueError("Authenticated hello required")
            body = hello["data"]
            if body.get("role") == "kid":
                ident = ctx.device_identity(body.get("token"))
                if body.get("device_id") != ident["device_id"]:
                    raise ValueError("Device identity mismatch")
            else:
                ident = ctx.session_identity(socket.cookies.get("multikid_session"))
                if body.get("role") not in {"parent", "child-view"} or body["role"] != ident["role"] and not (body["role"] == "parent" and ident["role"] == "admin"):
                    raise ValueError("Role mismatch")
                if digest(body.get("csrf_token", "")) != ident["csrf_hash"]:
                    raise ValueError("CSRF token required for WebSocket")
                if ident["role"] == "child-view":
                    with ctx.db.session() as db:
                        child = db.get(Child, ident["child_id"])
                        ident["id"] = child.parent_id
            peer = Peer(socket, ident["id"], ident["role"], ident.get("child_id"), ident.get("device_id"), ident.get("session_hash"), ident.get("token_hash"))
            if type(hello.get("id")) is not int or hello["id"] != peer.sender:
                raise ValueError("Sender identity mismatch")
            ctx.hub.add(peer)
            await ctx.hub.send(peer, -1, "hello_ack", {"role": peer.role, "child_id": peer.child_id})
            if peer.child_id:
                await ctx.hub.family(peer.user_id, peer.sender, "status_changed", {"status": "online", "online": True}, parents_only=True)
            while True:
                # Close at token/session expiry even if the client sends no messages.
                if peer.role == "kid":
                    ctx.device_identity(body.get("token"))
                else:
                    ctx.session_identity(socket.cookies.get("multikid_session"))
                try:
                    raw = await asyncio.wait_for(socket.receive_text(), timeout=15)
                except asyncio.TimeoutError:
                    continue
                try:
                    if len(raw.encode()) > 64000:
                        raise ValueError("Frame too large")
                    # Revocation or expiry may occur while receive_text is awaiting
                    # the next frame. Recheck at the actual authorization boundary.
                    if peer.role == "kid":
                        ctx.device_identity(body.get("token"))
                    else:
                        ctx.session_identity(socket.cookies.get("multikid_session"))
                    ctx.limiter.check((id(socket), "ws"), 120)
                    await dispatch(ctx, peer, json.loads(raw))
                except (ValueError, TypeError, HTTPException) as error:
                    await ctx.hub.send(peer, -1, "error_alert", {"message": error.detail if isinstance(error, HTTPException) else str(error)[:200]})
        except (HTTPException, ValueError, TypeError, asyncio.TimeoutError):
            with suppress(RuntimeError, OSError):
                await socket.close(code=1008)
        except WebSocketDisconnect:
            pass
        finally:
            if peer:
                ctx.hub.remove(peer)
                if peer.child_id:
                    online = any(p.child_id == peer.child_id and p.user_id == peer.user_id for p in ctx.hub.peers.values())
                    await ctx.hub.family(peer.user_id, peer.sender, "status_changed", {"online": online, "status": "online" if online else "offline"}, parents_only=True)

    @app.get("/", include_in_schema=False)
    def home():
        return RedirectResponse("/dashboard/login.html")

    @app.get("/docs/PRIVACY.md", include_in_schema=False)
    def privacy():
        return FileResponse(ROOT / "docs/PRIVACY.md", media_type="text/plain; charset=utf-8")

    if (ROOT / "dashboard").exists():
        app.mount("/dashboard", StaticFiles(directory=ROOT / "dashboard", html=True), name="dashboard")
    return app
