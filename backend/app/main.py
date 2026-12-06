import asyncio
import secrets
from datetime import timedelta
from contextlib import suppress
from typing import Literal
import asyncssh
from starlette.websockets import WebSocketDisconnect
from fastapi import Depends, FastAPI, HTTPException, Request, Response, WebSocket
from pydantic import BaseModel, Field, ConfigDict
from sqlalchemy import select, func, delete
from sqlalchemy.exc import IntegrityError
from .config import settings
from .db import SessionLocal, get_db, now
from .models import User, AuthSession, VM, VMAccess, AuditEvent, TerminalTicket, LoginAttempt, UserMFA
from .security import admin, identity, hasher, verify, digest, DUMMY_HASH, live_session, can_connect
from .ssh import bridge
from .audit import audit
from .console import router as console_router
from .groups import router as groups_router
from .authz import access_condition
from .account import router as account_router
from . import mfa
from .recordings import router as recordings_router, recording_lifespan
from .recording_store import Recorder, RecordingUnavailable, RecordingLimit
from .machine_identity import identity_fields
from .rdp import bridge as rdp_bridge, instruction as guac_instruction, RDPRejected

app = FastAPI(title="SecureGate", docs_url=None, redoc_url=None, openapi_url=None, lifespan=recording_lifespan)
app.include_router(console_router)
app.include_router(groups_router)
app.include_router(account_router)
app.include_router(recordings_router)

def source(request):
    return request.client.host if request.client else "unknown"

@app.middleware("http")
async def protect(request: Request, call_next):
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        if request.headers.get("origin") != settings.public_origin or request.headers.get("x-securegate-csrf") != "1":
            return Response("Invalid request origin or CSRF header", status_code=403)
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response

@app.get("/api/health")
def health(db=Depends(get_db)):
    db.execute(select(1))
    return {"status": "ok"}

class Login(BaseModel):
    otp: str = Field(default="", max_length=128)
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=1024)

def user_view(user):
    return {"id": user.id, "username": user.username, "email": user.email, "role": user.role}

@app.post("/api/auth/login")
def login(body: Login, request: Request, response: Response, db=Depends(get_db)):
    ip = source(request)
    # Serialize rate-limit accounting across workers using a Postgres advisory lock.
    if db.bind.dialect.name == "postgresql":
        from sqlalchemy import text
        db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:ip))"), {"ip": ip})
    cutoff = now() - timedelta(minutes=5)
    db.execute(delete(LoginAttempt).where(LoginAttempt.ts < cutoff))
    count = db.scalar(select(func.count()).select_from(LoginAttempt).where(LoginAttempt.source_ip == ip))
    if count >= 10:
        db.commit()
        raise HTTPException(429, "Too many login attempts; try again in five minutes")
    db.add(LoginAttempt(source_ip=ip))
    db.commit()
    user = db.scalar(select(User).where(User.username == body.username))
    valid = verify(body.password, user.password_hash if user else DUMMY_HASH)
    if not valid or not user or not user.is_active:
        audit(db, "auth.login", ip=ip, outcome="denied")
        db.commit()
        raise HTTPException(401, "Invalid credentials")
    # Throttle before taking account row locks: FK checks in the attempt insert
    # must never invert the lock order used by account-security operations.
    initial_hash = user.password_hash
    if body.otp:
        mfa.throttle(db, user.id)
    user = db.scalar(select(User).where(User.id == user.id).with_for_update().execution_options(populate_existing=True))
    if not user.is_active or (user.password_hash != initial_hash and not verify(body.password, user.password_hash)):
        audit(db, "auth.login", user.id, ip=ip, outcome="denied")
        db.commit()
        raise HTTPException(401, "Invalid credentials")
    factor = mfa.record(db, user.id)
    if factor and factor.is_enabled:
        if not body.otp:
            return {"mfa_required": True}
        if not mfa.accept_proof(db, factor, body.otp):
            audit(db, "auth.login", user.id, ip=ip, outcome="denied")
            db.commit()
            raise HTTPException(401, "Invalid or already used authentication code")
    token = secrets.token_urlsafe(32)
    session = AuthSession(user_id=user.id, token_hash=digest(token),
        expires_at=now() + timedelta(hours=settings.session_hours), ip=ip,
        user_agent=request.headers.get("user-agent", "")[:512])
    db.add(session)
    db.flush()
    audit(db, "auth.login", user.id, session_id=session.id, ip=ip)
    db.commit()
    response.set_cookie("securegate_session", token, httponly=True, secure=settings.cookie_secure,
                        samesite="strict", max_age=settings.session_hours * 3600, path="/")
    return user_view(user)

@app.get("/api/auth/me")
def me(who=Depends(identity)):
    return user_view(who[0])

@app.post("/api/auth/logout", status_code=204)
def logout(request: Request, response: Response, who=Depends(identity), db=Depends(get_db)):
    user, session = who
    session.revoked_at = now()
    audit(db, "auth.logout", user.id, session_id=session.id, ip=source(request))
    db.commit()
    response.delete_cookie("securegate_session", path="/", secure=settings.cookie_secure, httponly=True, samesite="strict")

@app.get("/api/vms")
def list_vms(who=Depends(identity), db=Depends(get_db)):
    user = who[0]
    query = select(VM).where(VM.is_active.is_(True))
    if user.role != "admin":
        query = query.where(access_condition(user.id))
    return [{"id": vm.id, "hostname": vm.hostname, "environment": vm.environment,
             "username": vm.username, "ip_address": vm.ip_address, "port": vm.port,
             "protocol": vm.protocol, "rdp_domain": vm.rdp_domain, "is_active": vm.is_active} for vm in db.scalars(query.order_by(VM.hostname))]

class VMInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    hostname: str = Field(min_length=1, max_length=253)
    protocol: Literal["ssh", "rdp"] = "ssh"
    rdp_domain: str = Field(default="", max_length=253, pattern=r"^[a-zA-Z0-9_.-]*$")
    rdp_cert_fingerprint: str = Field(default="", max_length=128)
    ip_address: str = Field(min_length=1, max_length=253, pattern=r"^[a-zA-Z0-9.:-]+$")
    port: int = Field(default=22, ge=1, le=65535)
    username: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_.@-]+$")
    environment: str = Field(min_length=1, max_length=64)
    credential_ref: str = Field(min_length=1, max_length=128, pattern=r"^[a-zA-Z0-9_-]+$")
    host_key_pem: str = Field(default="", max_length=4096)
    host_key_fingerprint: str = Field(default="", max_length=128)

@app.post("/api/admin/vms", status_code=201)
def create_vm(body: VMInput, request: Request, who=Depends(admin), db=Depends(get_db)):
    values = body.model_dump()
    if "port" not in body.model_fields_set and body.protocol == "rdp":
        values["port"] = 3389
    values.update(identity_fields(values))
    vm = VM(**values)
    db.add(vm)
    db.flush()
    audit(db, "vm.create", who[0].id, vm.id, ip=source(request))
    db.commit()
    return {"id": vm.id}

@app.delete("/api/admin/vms/{vm_id}", status_code=204)
def disable_vm(vm_id: int, request: Request, who=Depends(admin), db=Depends(get_db)):
    vm = db.get(VM, vm_id)
    if not vm:
        raise HTTPException(404, "VM not found")
    vm.is_active = False
    audit(db, "vm.disable", who[0].id, vm_id, ip=source(request))
    db.commit()

class NewUser(BaseModel):
    username: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=12, max_length=1024)

@app.post("/api/admin/users", status_code=201)
def create_user(body: NewUser, request: Request, who=Depends(admin), db=Depends(get_db)):
    user = User(username=body.username, email=body.email, password_hash=hasher.hash(body.password), role="user")
    db.add(user)
    try:
        db.flush()
        audit(db, "user.create", who[0].id, ip=source(request), details={"target_user_id": user.id})
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Username or email already exists")
    return user_view(user)

@app.put("/api/admin/vms/{vm_id}/access/{user_id}", status_code=204)
def grant(vm_id: int, user_id: int, request: Request, who=Depends(admin), db=Depends(get_db)):
    if not db.get(VM, vm_id) or not db.get(User, user_id):
        raise HTTPException(404, "User or VM not found")
    db.merge(VMAccess(user_id=user_id, vm_id=vm_id, granted_by=who[0].id))
    audit(db, "access.grant", who[0].id, vm_id, ip=source(request), details={"target_user_id": user_id})
    db.commit()

@app.delete("/api/admin/vms/{vm_id}/access/{user_id}", status_code=204)
def revoke(vm_id: int, user_id: int, request: Request, who=Depends(admin), db=Depends(get_db)):
    db.execute(delete(VMAccess).where(VMAccess.user_id == user_id, VMAccess.vm_id == vm_id))
    audit(db, "access.revoke", who[0].id, vm_id, ip=source(request), details={"target_user_id": user_id})
    db.commit()

class TicketRequest(BaseModel):
    vm_id: int

@app.post("/api/terminal/tickets")
@app.post("/api/desktop/tickets")
def issue_ticket(body: TicketRequest, request: Request, who=Depends(identity), db=Depends(get_db)):
    user, session = who
    vm = db.get(VM, body.vm_id)
    if not can_connect(db, user, vm):
        audit(db, "terminal.ticket", user.id, ip=source(request), outcome="denied")
        db.commit()
        raise HTTPException(403, "VM access denied")
    protocol = "rdp" if request.url.path == "/api/desktop/tickets" else "ssh"
    if vm.protocol != protocol:
        raise HTTPException(409, "Connection endpoint does not match the machine protocol")
    if protocol == "rdp" and not settings.rdp_enabled:
        raise HTTPException(503, "Windows desktop access is not enabled on this gateway")
    token = secrets.token_urlsafe(32)
    db.add(TerminalTicket(token_hash=digest(token), session_id=session.id, vm_id=vm.id, protocol=protocol,
                          expires_at=now() + timedelta(seconds=30)))
    # Expired unused tickets carry no audit value and can be removed opportunistically.
    db.execute(delete(TerminalTicket).where(TerminalTicket.expires_at < now(), TerminalTicket.consumed_at.is_(None)))
    db.commit()
    return {"ticket": token, "expires_in": 30}


def reserve_ticket(token, protocol="ssh"):
    with SessionLocal() as db:
        ticket = db.scalar(select(TerminalTicket).where(TerminalTicket.token_hash == digest(token)).with_for_update())
        if not ticket or ticket.protocol != protocol or ticket.consumed_at or ticket.expires_at <= now():
            return None
        session = db.get(AuthSession, ticket.session_id)
        if not session:
            return None
        user = db.scalar(select(User).where(User.id == session.user_id).with_for_update())
        vm = db.get(VM, ticket.vm_id)
        ticket.consumed_at = now()
        if not live_session(session) or not can_connect(db, user, vm) or vm.protocol != protocol:
            audit(db, "terminal.denied", user.id if user else None, ticket.vm_id, session.id, outcome="denied")
            ticket.ended_at = now()
            db.commit()
            return None
        count = db.scalar(select(func.count()).select_from(TerminalTicket).join(AuthSession).where(
            AuthSession.user_id == user.id, TerminalTicket.consumed_at.is_not(None),
            TerminalTicket.ended_at.is_(None), TerminalTicket.lease_until > now()))
        if count >= settings.terminal_concurrency:
            ticket.ended_at = now()
            db.commit()
            return None
        ticket.lease_until = now() + timedelta(seconds=90)
        audit(db, "terminal.start", user.id, vm.id, session.id, session.ip)
        db.commit()
        return ticket.id, session.id, user.id, vm

@app.websocket("/ws/terminal")
@app.websocket("/ws/desktop")
async def terminal(ws: WebSocket):
    if ws.headers.get("origin") != settings.public_origin:
        await ws.close(code=1008)
        return
    token = ws.query_params.get("ticket", "")
    if len(token) > 128:
        await ws.close(code=1008)
        return
    desktop = ws.url.path == "/ws/desktop"
    protocol = "rdp" if desktop else "ssh"
    if desktop and (not settings.rdp_enabled or "guacamole" not in ws.scope.get("subprotocols", [])):
        await ws.close(code=1008)
        return
    reserved = await asyncio.to_thread(reserve_ticket, token, protocol)
    if not reserved:
        await ws.close(code=1008)
        return
    ticket_id, session_id, user_id, vm = reserved
    outcome = "success"
    recorder = Recorder(ticket_id, protocol) if settings.recording_enabled else None
    async def error(message):
        if desktop:
            await ws.send_text(guac_instruction("error", message, 0x0200))
        else:
            await ws.send_json({"type": "error", "message": message})
    def check():
        with SessionLocal() as db:
            session = db.get(AuthSession, session_id)
            ticket = db.get(TerminalTicket, ticket_id)
            if ticket.ended_at or not live_session(session) or not can_connect(db, db.get(User, user_id), db.get(VM, vm.id)):
                return False
            session.last_seen_at = now()
            db.get(TerminalTicket, ticket_id).lease_until = now() + timedelta(seconds=30)
            db.commit()
            return True
    try:
        await ws.accept(subprotocol="guacamole" if desktop else None)
        connect_bridge = rdp_bridge if desktop else bridge
        if recorder:
            await connect_bridge(ws, vm, lambda: asyncio.to_thread(check), recorder)
        else:
            await connect_bridge(ws, vm, lambda: asyncio.to_thread(check))
    except asyncio.CancelledError:
        outcome = "cancelled"
        raise
    except WebSocketDisconnect:
        outcome = "success"
    except RecordingLimit:
        outcome = "recording_limit"
        with suppress(Exception):
            await error("Recording limit reached. Reconnect to start a new session.")
    except RecordingUnavailable:
        outcome = "recording_failed"
        with suppress(Exception):
            await error("Session recording is unavailable. Connection closed.")
    except asyncssh.HostKeyNotVerifiable:
        outcome = "host_key_rejected"
        with suppress(Exception):
            await error("Host key verification failed")
    except RDPRejected:
        outcome = "rdp_rejected"
        with suppress(Exception):
            await error("RDP connection rejected. Check the approved certificate fingerprint, Windows credentials and server availability.")
    except Exception:
        outcome = "failed"
        # Exception strings can contain secret provider responses; never send or log them.
        with suppress(Exception):
            await error("Remote desktop connection ended" if desktop else "Terminal connection ended")
    finally:
        if recorder:
            try:
                await asyncio.shield(recorder.finish(outcome))
            except Exception:
                outcome = "recording_failed"
        def finish():
            with SessionLocal() as db:
                db.get(TerminalTicket, ticket_id).ended_at = now()
                audit(db, "terminal.end", user_id, vm.id, session_id, outcome=outcome)
                db.commit()
        await asyncio.shield(asyncio.to_thread(finish))
        with suppress(Exception):
            await ws.close(code=1000 if outcome == "success" else 1011)
