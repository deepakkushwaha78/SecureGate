"""Encrypted TOTP seeds, monotonic counter checks, and one-use recovery codes."""
import hmac
import re
import secrets
import time
from datetime import timedelta
from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException
import pyotp
from sqlalchemy import select, func, delete, text
from .config import settings
from .db import now
from .models import UserMFA, MFARecovery, SecurityAttempt
from .security import digest


def cipher():
    if not settings.mfa_encryption_key:
        raise HTTPException(503, "MFA encryption is not configured")
    try:
        return Fernet(settings.mfa_encryption_key.encode())
    except (ValueError, TypeError):
        raise HTTPException(503, "MFA encryption configuration is invalid")


def throttle(db, user_id):
    if db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(2, :user_id)"), {"user_id": user_id})
    cutoff = now() - timedelta(minutes=5)
    db.execute(delete(SecurityAttempt).where(SecurityAttempt.user_id == user_id, SecurityAttempt.ts < cutoff))
    count = db.scalar(select(func.count()).select_from(SecurityAttempt).where(SecurityAttempt.user_id == user_id))
    if count >= 10:
        db.commit()
        raise HTTPException(429, "Too many security attempts; try again in five minutes")
    db.add(SecurityAttempt(user_id=user_id))
    db.commit()


def record(db, user_id):
    return db.scalar(select(UserMFA).where(UserMFA.user_id == user_id).with_for_update().execution_options(populate_existing=True))


def current_counter():
    return int(time.time()) // 30


def accept_totp(mfa, code):
    if not re.fullmatch(r"[0-9]{6}", code or ""):
        return False
    try:
        secret = cipher().decrypt(mfa.secret_encrypted.encode()).decode()
    except InvalidToken:
        raise HTTPException(503, "MFA encryption key cannot decrypt this account")
    totp = pyotp.TOTP(secret)
    current = current_counter()
    for counter in (current, current - 1, current + 1):
        if counter > mfa.last_counter and hmac.compare_digest(totp.at(counter * 30), code):
            mfa.last_counter = counter
            return True
    return False


def recovery_hash(value):
    return digest(value.strip().replace("-", "").upper())


def accept_proof(db, mfa, code):
    if not mfa or not mfa.is_enabled:
        return True
    if accept_totp(mfa, code):
        return True
    normalized = (code or "").strip().replace("-", "").upper()
    if not re.fullmatch(r"[A-F0-9]{32}", normalized):
        return False
    recovery = db.get(MFARecovery, (mfa.user_id, recovery_hash(normalized)))
    if recovery and recovery.used_at is None:
        recovery.used_at = now()
        return True
    return False


def new_recovery_codes(db, user_id):
    db.execute(delete(MFARecovery).where(MFARecovery.user_id == user_id))
    codes = []
    for _ in range(10):
        raw = secrets.token_hex(16).upper()
        code = "-".join(raw[index:index + 4] for index in range(0, 32, 4))
        codes.append(code)
        db.add(MFARecovery(user_id=user_id, code_hash=recovery_hash(code)))
    return codes
