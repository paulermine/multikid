"""Dictionary-dispatched, authenticated family-scoped WebSocket operations."""
import asyncio
import time
from dataclasses import dataclass
from typing import Any
import anyio
from fastapi import WebSocketDisconnect
from .db import Child, ExtraRequest, Message
from .schemas import SiteInput, registrable


@dataclass
class Peer:
    socket: Any
    user_id: int
    role: str
    child_id: int | None = None
    device_id: str | None = None
    session_hash: str | None = None
    token_hash: str | None = None

    @property
    def sender(self):
        return self.child_id if self.role in {"kid", "child-view"} else 0


class Hub:
    def __init__(self):
        # Multiple parents' browser sessions and multiple devices per child are supported.
        self.peers = {}
        self.activity = {}
        self.device_policy_version = {}

    def add(self, peer):
        self.peers[id(peer.socket)] = peer

    def remove(self, peer):
        self.peers.pop(id(peer.socket), None)
        if peer.device_id:
            self.activity.pop(peer.device_id, None)

    async def send(self, peer, sender, func, data):
        try:
            await asyncio.wait_for(peer.socket.send_json({"id": sender, "func": func, "data": data, "v": 1}), timeout=2)
            return True
        except (RuntimeError, OSError, WebSocketDisconnect, asyncio.TimeoutError,
                anyio.BrokenResourceError, anyio.ClosedResourceError):
            self.remove(peer)
            return False

    async def family(self, parent_id, sender, func, data, *, child_ids=None, parents_only=False):
        targets = []
        for peer in list(self.peers.values()):
            if peer.user_id != parent_id:
                continue
            if parents_only and peer.role not in {"parent", "admin"}:
                continue
            if child_ids is not None and peer.child_id not in child_ids:
                continue
            targets.append(peer)
        return sum(await asyncio.gather(*(self.send(peer, sender, func, data) for peer in targets)))

    async def device_command(self, device_id, command):
        targets = [peer for peer in list(self.peers.values()) if peer.device_id == device_id]
        await asyncio.gather(*(self.send(peer, -1, "command", command) for peer in targets))


async def get_all_kids(ctx, peer, data):
    await ctx.hub.send(peer, 0, "all_kids_data", ctx.kids(peer.user_id))


async def status_update(ctx, peer, data):
    statuses = {"eat": "eating", "sleep": "sleeping", "play": "playing", "study": "studying", "out": "outside"}
    status = str(data.get("status", "")).lower()
    status = statuses.get(status, status)
    if status not in {"eating", "sleeping", "playing", "studying", "outside"}:
        raise ValueError("Unknown status")
    with ctx.db.session() as db:
        ctx.owned(db, peer.user_id, peer.child_id).status = status
    await ctx.hub.family(peer.user_id, peer.sender, "status_changed", {"status": status}, parents_only=True)


async def send_message(ctx, peer, data):
    text = data.get("text")
    if not isinstance(text, str) or not 1 <= len(text.strip()) <= 500:
        raise ValueError("Message must contain 1–500 characters")
    target = data.get("to")
    if peer.role in {"kid", "child-view"}:
        if target not in ([0], "parents"):
            raise ValueError("Children may message their own parents")
        ids = [peer.child_id]
        target_parents = True
    else:
        with ctx.db.session() as db:
            owned = {c.id for c in db.query(Child).filter_by(parent_id=peer.user_id)}
        if target == "all":
            ids = sorted(owned)
        elif isinstance(target, list) and target and all(type(x) is int and x in owned for x in target):
            ids = list(set(target))
        else:
            raise ValueError("Select children belonging to your family")
        target_parents = False
    for child_id in ids:
        with ctx.db.session() as db:
            db.add(Message(parent_id=peer.user_id, child_id=child_id, sender_id=peer.sender,
                           text=ctx.cipher.encrypt(text.strip()), created=time.time()))
        if target_parents:
            delivered = await ctx.hub.family(peer.user_id, peer.sender, "incoming_message", {"text": text.strip()}, parents_only=True)
        else:
            delivered = await ctx.hub.family(peer.user_id, peer.sender, "incoming_message", {"text": text.strip()}, child_ids=[child_id])
        if not delivered:
            await ctx.hub.send(peer, -1, "error_alert", {"message": "Target offline; message saved in family history"})
    await ctx.hub.send(peer, -1, "message_sent", {"recipients": len(ids)})


async def sos(ctx, peer, data):
    # A child's SOS alerts all parents in its own family; parents alert that family's children.
    await ctx.hub.family(peer.user_id, peer.sender, "sos_alert", {}, parents_only=peer.role in {"kid", "child-view"})


async def activity_update(ctx, peer, data):
    app, domain = data.get("app", ""), data.get("domain", "")
    if not isinstance(app, str) or len(app) > 200 or any(x in app for x in "/\\\n\r"):
        raise ValueError("App must be an executable name")
    if domain:
        domain = registrable(domain)
    if "url" in data and data["url"]:
        raise ValueError("Full URLs are prohibited; use domain only")
    ctx.hub.activity[peer.device_id or f"view:{peer.child_id}"] = {"app": app, "domain": domain, "child_id": peer.child_id}
    await ctx.hub.family(peer.user_id, peer.sender, "kid_activity", {"app": app, "domain": domain}, parents_only=True)


async def restricted_site_hit(ctx, peer, data):
    host = registrable(data.get("domain", ""))
    # Persistence uses the exact F3 event batch API, rather than a second log schema.
    await ctx.hub.family(peer.user_id, peer.sender, "restricted_alert", {"domain": host}, parents_only=True)


async def add_restricted_site(ctx, peer, data):
    body = SiteInput.model_validate({"child_id": data.get("child_id", data.get("kid_id")),
                                    "domain": data.get("domain"), "category": data.get("category", "unclassified")})
    result = ctx.save_site(peer.user_id, body, "websocket")
    await ctx.notify_policy(peer.user_id, result["affected"])
    await ctx.hub.send(peer, -1, "restricted_sites_data", ctx.sites(peer.user_id))


async def unlock_request(ctx, peer, data):
    with ctx.db.session() as db:
        pending = db.query(ExtraRequest).filter_by(child_id=peer.child_id, status="pending").first()
        if not pending:
            pending = ExtraRequest(child_id=peer.child_id, created=time.time(), status="pending")
            db.add(pending)
            db.flush()
        result = {"id": pending.id, "child_id": peer.child_id, "created_at": ctx.iso(pending.created), "status": pending.status}
    await ctx.hub.family(peer.user_id, peer.sender, "request_added", result, parents_only=True)
    await ctx.hub.send(peer, -1, "request_received", result)


async def get_reports(ctx, peer, data):
    child_id = peer.child_id if peer.role in {"kid", "child-view"} else data.get("child_id")
    await ctx.hub.send(peer, -1, "reports_data", ctx.reports(peer.user_id, child_id, 7))


async def get_audit(ctx, peer, data):
    child_id = peer.child_id if peer.role in {"kid", "child-view"} else data.get("child_id")
    await ctx.hub.send(peer, -1, "audit_data", ctx.audits(peer.user_id, child_id, 100, 0))


HANDLERS = {
    "get_all_kids": get_all_kids, "status_update": status_update, "send_message": send_message,
    "broadcast_sos": sos, "sos": sos, "activity_update": activity_update,
    "restricted_site_hit": restricted_site_hit, "add_restricted_site": add_restricted_site,
    "unlock_request": unlock_request, "request_extra_time": unlock_request,
    "get_reports": get_reports, "get_audit": get_audit,
}
PARENT_FUNCTIONS = {"get_all_kids", "send_message", "broadcast_sos", "add_restricted_site", "get_reports", "get_audit"}
KID_FUNCTIONS = {"status_update", "send_message", "sos", "broadcast_sos", "unlock_request", "request_extra_time", "get_reports", "get_audit"}
DEVICE_FUNCTIONS = KID_FUNCTIONS | {"activity_update", "restricted_site_hit"}


async def dispatch(ctx, peer, envelope):
    if not isinstance(envelope, dict) or set(envelope) - {"id", "func", "data", "v"}:
        raise ValueError("Invalid envelope")
    if type(envelope.get("id")) is not int or envelope["id"] != peer.sender:
        raise ValueError("Sender is bound to authenticated connection")
    if envelope.get("v", 1) != 1 or not isinstance(envelope.get("data"), dict):
        raise ValueError("Unsupported protocol version or payload")
    func = envelope.get("func")
    allowed = PARENT_FUNCTIONS if peer.role in {"parent", "admin"} else DEVICE_FUNCTIONS if peer.role == "kid" else KID_FUNCTIONS
    if not isinstance(func, str) or func not in allowed:
        raise ValueError("Function not allowed for this role")
    await HANDLERS[func](ctx, peer, envelope["data"])
