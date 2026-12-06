"""Administrative console APIs. Responses contain public metadata only."""
from datetime import timedelta
from typing import Literal
import asyncssh
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field, ConfigDict
from sqlalchemy import select, func, or_, update
from .audit import audit
from .config import settings
from .db import get_db, now
from .models import User, VM, VMAccess, AuthSession, AuditEvent, TerminalTicket, SessionRecording
from .security import admin
from .machine_identity import identity_fields

router = APIRouter(prefix="/api/admin", dependencies=[Depends(admin)])


def vm_view(vm):
    return {key: getattr(vm, key) for key in ("id", "hostname", "ip_address", "port", "username",
        "environment", "credential_ref", "host_key_type", "host_key_fingerprint", "host_key_pem", "is_active",
        "protocol", "rdp_domain", "rdp_cert_fingerprint")}


def person_view(user):
    return {key: getattr(user, key) for key in ("id", "username", "email", "role", "is_active", "created_at")}


def page(db, query, offset, limit):
    total = db.scalar(select(func.count()).select_from(query.order_by(None).subquery()))
    return db.scalars(query.offset(offset).limit(limit)).all(), total


def active_tickets():
    return (TerminalTicket.consumed_at.is_not(None), TerminalTicket.ended_at.is_(None), TerminalTicket.lease_until > now())


@router.get("/overview")
def overview(db=Depends(get_db)):
    count = lambda model, *conditions: db.scalar(select(func.count()).select_from(model).where(*conditions))
    return {
        "machines": count(VM), "active_machines": count(VM, VM.is_active.is_(True)),
        "users": count(User), "active_users": count(User, User.is_active.is_(True)),
        "active_sessions": count(TerminalTicket, *active_tickets()),
        "events_24h": count(AuditEvent, AuditEvent.ts >= now() - timedelta(days=1)),
        "denied_24h": count(AuditEvent, AuditEvent.ts >= now() - timedelta(days=1), AuditEvent.outcome != "success"),
        "security": {"session_hours": settings.session_hours, "session_idle_minutes": settings.session_idle_minutes,
            "terminal_idle_seconds": settings.terminal_idle_seconds, "terminal_max_seconds": settings.terminal_max_seconds,
            "terminal_concurrency": settings.terminal_concurrency, "secure_cookies": settings.cookie_secure,
            "ticket_ttl_seconds": 30, "recording_enabled": settings.recording_enabled,
            "recording_retention_days": settings.recording_retention_days, "rdp_enabled": settings.rdp_enabled},
    }


@router.get("/vms")
def machines(q: str = Query("", max_length=100), status: Literal["all", "active", "disabled"] = "all",
             offset: int = Query(0, ge=0), limit: int = Query(15, ge=1, le=200), db=Depends(get_db)):
    query = select(VM)
    if q:
        query = query.where(or_(VM.hostname.icontains(q, autoescape=True), VM.ip_address.icontains(q, autoescape=True), VM.environment.icontains(q, autoescape=True)))
    if status != "all":
        query = query.where(VM.is_active.is_(status == "active"))
    rows, total = page(db, query.order_by(VM.hostname, VM.id), offset, limit)
    return {"items": [vm_view(vm) for vm in rows], "total": total}


class VMChanges(BaseModel):
    model_config = ConfigDict(extra="forbid")
    hostname: str | None = Field(default=None, min_length=1, max_length=253)
    protocol: Literal["ssh", "rdp"] | None = None
    rdp_domain: str | None = Field(default=None, max_length=253, pattern=r"^[a-zA-Z0-9_.-]*$")
    rdp_cert_fingerprint: str | None = Field(default=None, max_length=128)
    ip_address: str | None = Field(default=None, min_length=1, max_length=253, pattern=r"^[a-zA-Z0-9.:-]+$")
    port: int | None = Field(default=None, ge=1, le=65535)
    username: str | None = Field(default=None, min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_.@-]+$")
    environment: str | None = Field(default=None, min_length=1, max_length=64)
    credential_ref: str | None = Field(default=None, min_length=1, max_length=128, pattern=r"^[a-zA-Z0-9_-]+$")
    host_key_pem: str | None = Field(default=None, max_length=4096)
    host_key_fingerprint: str | None = Field(default=None, max_length=128)
    is_active: bool | None = None


@router.patch("/vms/{vm_id}")
def edit_machine(vm_id: int, body: VMChanges, request: Request, who=Depends(admin), db=Depends(get_db)):
    vm = db.get(VM, vm_id)
    if not vm:
        raise HTTPException(404, "Machine not found")
    changes = body.model_dump(exclude_unset=True)
    if any(value is None for value in changes.values()):
        raise HTTPException(422, "Fields cannot be null")
    if changes.get("protocol", vm.protocol) != vm.protocol:
        raise HTTPException(409, "Register a separate machine to change its connection protocol")
    pin_fields = {"host_key_pem", "host_key_fingerprint"}
    if pin_fields & changes.keys():
        if not pin_fields <= changes.keys():
            raise HTTPException(422, "Supply both the approved public host key and fingerprint")
    validated = identity_fields({**vm_view(vm), **changes})
    changes.update({key: value for key, value in validated.items() if getattr(vm, key) != value})
    for name, value in changes.items():
        setattr(vm, name, value)
    audit(db, "vm.update", who[0].id, vm_id, ip=request.client.host if request.client else "",
          details={"fields": sorted(changes)})
    db.commit()
    return vm_view(vm)


@router.get("/users")
def people(q: str = Query("", max_length=100), offset: int = Query(0, ge=0),
           limit: int = Query(15, ge=1, le=200), db=Depends(get_db)):
    query = select(User)
    if q:
        query = query.where(or_(User.username.icontains(q, autoescape=True), User.email.icontains(q, autoescape=True)))
    rows, total = page(db, query.order_by(User.username, User.id), offset, limit)
    return {"items": [person_view(user) for user in rows], "total": total}


class UserChanges(BaseModel):
    model_config = ConfigDict(extra="forbid")
    is_active: bool


@router.patch("/users/{user_id}")
def edit_person(user_id: int, body: UserChanges, request: Request, who=Depends(admin), db=Depends(get_db)):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(404, "User not found")
    if not body.is_active and user.role == "admin":
        raise HTTPException(409, "Administrator accounts cannot be disabled in this console")
    user.is_active = body.is_active
    if not user.is_active:
        db.execute(update(AuthSession).where(AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None)).values(revoked_at=now()))
    audit(db, "user.enable" if user.is_active else "user.disable", who[0].id,
          ip=request.client.host if request.client else "", details={"target_user_id": user_id})
    db.commit()
    return person_view(user)


@router.get("/access")
def access(q: str = Query("", max_length=100), offset: int = Query(0, ge=0),
           limit: int = Query(15, ge=1, le=200), db=Depends(get_db)):
    query = select(VMAccess, User.username, VM.hostname).select_from(VMAccess).join(User, User.id == VMAccess.user_id).join(VM, VM.id == VMAccess.vm_id)
    if q:
        query = query.where(or_(User.username.icontains(q, autoescape=True), VM.hostname.icontains(q, autoescape=True)))
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    rows = db.execute(query.order_by(VMAccess.created_at.desc(), VMAccess.user_id, VMAccess.vm_id).offset(offset).limit(limit))
    return {"total": total, "items": [{"user_id": grant.user_id, "vm_id": grant.vm_id,
        "username": username, "hostname": hostname, "created_at": grant.created_at, "granted_by": grant.granted_by}
        for grant, username, hostname in rows]}


@router.get("/audit")
def events(q: str = Query("", max_length=100), outcome: Literal["all", "success", "other"] = "all",
           offset: int = Query(0, ge=0), limit: int = Query(15, ge=1, le=100), db=Depends(get_db)):
    query = select(AuditEvent, User.username, VM.hostname).select_from(AuditEvent).outerjoin(User, User.id == AuditEvent.actor_user_id).outerjoin(VM, VM.id == AuditEvent.target_vm_id)
    if q:
        query = query.where(or_(AuditEvent.action.icontains(q, autoescape=True), User.username.icontains(q, autoescape=True), VM.hostname.icontains(q, autoescape=True)))
    if outcome != "all":
        query = query.where(AuditEvent.outcome == "success" if outcome == "success" else AuditEvent.outcome != "success")
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    rows = db.execute(query.order_by(AuditEvent.id.desc()).offset(offset).limit(limit))
    return {"total": total, "items": [{"id": row.id, "ts": row.ts, "action": row.action,
        "actor_user_id": row.actor_user_id, "actor": username or "Unauthenticated", "target_vm_id": row.target_vm_id,
        "machine": hostname, "outcome": row.outcome, "source_ip": row.source_ip, "details": row.details}
        for row, username, hostname in rows]}


@router.get("/sessions")
def sessions(offset: int = Query(0, ge=0), limit: int = Query(15, ge=1, le=100), db=Depends(get_db)):
    query = select(TerminalTicket, User.username, VM.hostname).select_from(TerminalTicket).join(AuthSession, AuthSession.id == TerminalTicket.session_id).join(User, User.id == AuthSession.user_id).join(VM, VM.id == TerminalTicket.vm_id).where(TerminalTicket.consumed_at.is_not(None), TerminalTicket.lease_until.is_not(None))
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    rows = db.execute(query.order_by(TerminalTicket.consumed_at.desc(), TerminalTicket.id.desc()).offset(offset).limit(limit))
    results = list(rows)
    ids = [ticket.id for ticket, _, _ in results]
    recordings = {row.ticket_id: row for row in db.scalars(select(SessionRecording).where(SessionRecording.ticket_id.in_(ids)))} if ids else {}
    def recording_info(ticket_id):
        row = recordings.get(ticket_id)
        if not row:
            return {"recording_status": "not_recorded"}
        status = "expired" if row.expires_at <= now() and row.status != "deleted" else row.status
        return {"recording_status": status, "recording_duration": row.duration_ms / 1000,
                "recording_expires_at": row.expires_at}
    return {"total": total, "items": [{"id": ticket.id, "username": username, "hostname": hostname, "protocol": ticket.protocol,
        "started_at": ticket.consumed_at, "ended_at": ticket.ended_at,
        "status": "active" if not ticket.ended_at and ticket.lease_until > now() else "ended" if ticket.ended_at else "expired",
        **recording_info(ticket.id)} for ticket, username, hostname in results]}



@router.post("/sessions/{ticket_id}/terminate", status_code=204)
def terminate(ticket_id: int, request: Request, who=Depends(admin), db=Depends(get_db)):
    ticket = db.scalar(select(TerminalTicket).where(TerminalTicket.id == ticket_id).with_for_update())
    if not ticket or not ticket.consumed_at or not ticket.lease_until:
        raise HTTPException(404, "Terminal session not found")
    if not ticket.ended_at:
        ticket.ended_at = now()
        audit(db, "terminal.terminate", who[0].id, ticket.vm_id, ticket.session_id,
              ip=request.client.host if request.client else "", details={"terminal_id": ticket_id})
    db.commit()
