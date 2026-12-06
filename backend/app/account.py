import base64
import io
import secrets
from datetime import timedelta
from fastapi import APIRouter, Depends, HTTPException, Request, Response, Query
from pydantic import BaseModel, Field, ConfigDict
import pyotp
import qrcode
import qrcode.image.svg
from sqlalchemy import select, update, delete, func
from .audit import audit
from .config import settings
from .db import get_db, now
from .models import User, UserMFA, MFARecovery, AuthSession
from .security import identity, verify, hasher, digest
from . import mfa

router = APIRouter(prefix="/api/account", dependencies=[Depends(identity)])

class Proof(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: str = Field(min_length=1, max_length=1024)
    code: str = Field(default="", max_length=128)

class PasswordChange(Proof):
    new_password: str = Field(min_length=12, max_length=1024)

class OTP(BaseModel):
    code: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")


def source(request):
    return request.client.host if request.client else ""


def locked_user(db, user_id):
    return db.scalar(select(User).where(User.id == user_id).with_for_update().execution_options(populate_existing=True))


def reauthenticate(db, who, body, request):
    mfa.throttle(db, who[0].id)
    user = locked_user(db, who[0].id)
    factor = mfa.record(db, user.id)
    if not verify(body.password, user.password_hash) or not mfa.accept_proof(db, factor, body.code):
        audit(db, "account.reauth", user.id, ip=source(request), outcome="denied")
        db.commit()
        raise HTTPException(403, "Password or authentication code is invalid or already used")
    return user, factor


def revoke_others(db, user_id, current_id):
    db.execute(update(AuthSession).where(AuthSession.user_id == user_id, AuthSession.id != current_id,
                                        AuthSession.revoked_at.is_(None)).values(revoked_at=now()))


@router.get("/security")
def status(who=Depends(identity), db=Depends(get_db)):
    factor = db.get(UserMFA, who[0].id)
    return {"mfa_available": bool(settings.mfa_encryption_key), "mfa_enabled": bool(factor and factor.is_enabled),
            "recovery_codes_remaining": db.scalar(select(func.count()).select_from(MFARecovery).where(
                MFARecovery.user_id == who[0].id, MFARecovery.used_at.is_(None))),
            "username": who[0].username, "email": who[0].email}


@router.post("/mfa/setup")
def setup(body: Proof, request: Request, who=Depends(identity), db=Depends(get_db)):
    user, factor = reauthenticate(db, who, body, request)
    if factor and factor.is_enabled:
        raise HTTPException(409, "MFA is already enabled")
    secret = pyotp.random_base32()
    encrypted = mfa.cipher().encrypt(secret.encode()).decode()
    if not factor:
        factor = UserMFA(user_id=user.id, secret_encrypted=encrypted)
        db.add(factor)
    factor.secret_encrypted = encrypted
    factor.last_counter = -1
    factor.pending_at = now()
    uri = pyotp.TOTP(secret).provisioning_uri(name=user.username, issuer_name="SecureGate")
    image = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage)
    buffer = io.BytesIO()
    image.save(buffer)
    audit(db, "mfa.setup", user.id, ip=source(request))
    db.commit()
    return {"secret": secret, "provisioning_uri": uri,
            "qr_data_url": "data:image/svg+xml;base64," + base64.b64encode(buffer.getvalue()).decode(), "expires_in": 600}


@router.post("/mfa/confirm")
def confirm(body: OTP, request: Request, who=Depends(identity), db=Depends(get_db)):
    mfa.throttle(db, who[0].id)
    locked_user(db, who[0].id)
    factor = mfa.record(db, who[0].id)
    if not factor or factor.is_enabled or not factor.pending_at or factor.pending_at < now() - timedelta(minutes=10):
        raise HTTPException(409, "MFA setup expired or is unavailable; start again")
    if not mfa.accept_totp(factor, body.code):
        audit(db, "mfa.confirm", who[0].id, ip=source(request), outcome="denied")
        db.commit()
        raise HTTPException(403, "Authentication code is invalid")
    factor.is_enabled = True
    factor.pending_at = None
    codes = mfa.new_recovery_codes(db, who[0].id)
    revoke_others(db, who[0].id, who[1].id)
    audit(db, "mfa.enable", who[0].id, ip=source(request))
    db.commit()
    return {"recovery_codes": codes}


@router.post("/mfa/recovery-codes")
def regenerate(body: Proof, request: Request, who=Depends(identity), db=Depends(get_db)):
    user, factor = reauthenticate(db, who, body, request)
    if not factor or not factor.is_enabled:
        raise HTTPException(409, "Enable MFA first")
    codes = mfa.new_recovery_codes(db, user.id)
    audit(db, "mfa.recovery.regenerate", user.id, ip=source(request))
    db.commit()
    return {"recovery_codes": codes}


@router.post("/mfa/disable", status_code=204)
def disable(body: Proof, request: Request, who=Depends(identity), db=Depends(get_db)):
    user, factor = reauthenticate(db, who, body, request)
    if not factor or not factor.is_enabled:
        raise HTTPException(409, "MFA is not enabled")
    db.delete(factor)
    db.execute(delete(MFARecovery).where(MFARecovery.user_id == user.id))
    revoke_others(db, user.id, who[1].id)
    audit(db, "mfa.disable", user.id, ip=source(request))
    db.commit()


@router.post("/password", status_code=204)
def password(body: PasswordChange, request: Request, response: Response, who=Depends(identity), db=Depends(get_db)):
    user, _ = reauthenticate(db, who, body, request)
    if body.password == body.new_password:
        raise HTTPException(422, "Choose a different password")
    user.password_hash = hasher.hash(body.new_password)
    revoke_others(db, user.id, who[1].id)
    token = secrets.token_urlsafe(32)
    who[1].token_hash = digest(token)
    audit(db, "account.password.change", user.id, ip=source(request))
    db.commit()
    response.set_cookie("securegate_session", token, httponly=True, secure=settings.cookie_secure,
                        samesite="strict", max_age=max(1, int((who[1].expires_at - now()).total_seconds())), path="/")


@router.get("/sessions")
def sessions(offset: int = Query(0, ge=0), limit: int = Query(15, ge=1, le=100), who=Depends(identity), db=Depends(get_db)):
    query = select(AuthSession).where(AuthSession.user_id == who[0].id, AuthSession.revoked_at.is_(None),
        AuthSession.expires_at > now(), AuthSession.last_seen_at > now() - timedelta(minutes=settings.session_idle_minutes))
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    return {"total": total, "items": [{"id": row.id, "current": row.id == who[1].id, "ip": row.ip,
        "user_agent": row.user_agent, "last_seen_at": row.last_seen_at, "expires_at": row.expires_at}
        for row in db.scalars(query.order_by(AuthSession.last_seen_at.desc()).offset(offset).limit(limit))]}


@router.post("/sessions/revoke-others", status_code=204)
def revoke_other_sessions(request: Request, who=Depends(identity), db=Depends(get_db)):
    revoke_others(db, who[0].id, who[1].id)
    audit(db, "account.sessions.revoke", who[0].id, ip=source(request))
    db.commit()


@router.delete("/sessions/{session_id}", status_code=204)
def revoke_session(session_id: int, request: Request, who=Depends(identity), db=Depends(get_db)):
    session = db.get(AuthSession, session_id)
    if not session or session.user_id != who[0].id:
        raise HTTPException(404, "Session not found")
    session.revoked_at = now()
    audit(db, "account.session.revoke", who[0].id, session_id=session.id, ip=source(request))
    db.commit()
