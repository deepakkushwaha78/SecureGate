import hashlib
import secrets
from datetime import timedelta
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError
from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from .config import settings
from .db import get_db, now
from .models import AuthSession, User, VM
from .authz import access_condition

hasher = PasswordHasher()
DUMMY_HASH = hasher.hash(secrets.token_urlsafe(32))

def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()

def verify(password, encoded):
    try:
        return hasher.verify(encoded, password)
    except (VerificationError, InvalidHashError):
        return False

def live_session(session):
    return bool(session and not session.revoked_at and session.expires_at > now()
                and session.last_seen_at > now() - timedelta(minutes=settings.session_idle_minutes))

def identity(request: Request, db=Depends(get_db)):
    token = request.cookies.get("securegate_session", "")
    session = db.scalar(select(AuthSession).where(AuthSession.token_hash == digest(token)))
    user = db.get(User, session.user_id) if session else None
    if not live_session(session) or not user or not user.is_active:
        raise HTTPException(401, "Authentication required")
    session.last_seen_at = now()
    db.commit()
    return user, session

def admin(who=Depends(identity)):
    if who[0].role != "admin":
        raise HTTPException(403, "Administrator required")
    return who

def can_connect(db, user, vm):
    if not user or not user.is_active or not vm or not vm.is_active:
        return False
    return user.role == "admin" or bool(db.scalar(select(VM.id).where(VM.id == vm.id, access_condition(user.id))))
