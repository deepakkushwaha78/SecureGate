"""Bounded, separately encrypted terminal recordings. No input/keystroke capture."""
import asyncio
import base64
import hashlib
import json
import math
import os
from pathlib import Path
import re
import time
from datetime import timedelta
from uuid import uuid4
from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import select, func, case, text
from .audit import audit
from .config import settings
from .db import SessionLocal, now
from .models import SessionRecording, TerminalTicket, AuthSession

END_RESERVE = 4096

class RecordingUnavailable(Exception):
    pass

class RecordingLimit(Exception):
    pass


def cipher():
    try:
        return Fernet(settings.recording_encryption_key.encode())
    except (ValueError, TypeError):
        raise RecordingUnavailable("Recording encryption is not configured") from None


def directory():
    root = Path(settings.recording_dir)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    root.chmod(0o700)
    return root


def path_for(file_key):
    if not re.fullmatch(r"[a-f0-9]{32}", file_key):
        raise RecordingUnavailable("Invalid recording identifier")
    return directory() / (file_key + ".sgrec")


def storage_lock(db):
    if db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(3, 0)"))


def _cleanup(db):
    """Caller holds the storage lock. Expiration removes files, not audit history."""
    cutoff = now()
    expired = db.scalars(select(SessionRecording).where(SessionRecording.expires_at <= cutoff,
        SessionRecording.status.notin_(["recording", "deleted", "expired"]))).all()
    count = 0
    for row in expired:
        path_for(row.file_key).unlink(missing_ok=True)
        row.status = "expired"
        row.size_bytes = 0
        row.reserved_bytes = 0
        count += 1
    stale = db.scalars(select(SessionRecording).join(TerminalTicket).where(
        SessionRecording.status == "recording", TerminalTicket.lease_until < cutoff - timedelta(minutes=2))).all()
    for row in stale:
        row.status = "interrupted"
        path = path_for(row.file_key)
        row.size_bytes = path.stat().st_size if path.exists() else 0
        # Retain the reservation: a delayed worker may still have this file open.
    if count:
        audit(db, "recording.retention", ip="system", details={"expired_count": count})
    known = set(db.scalars(select(SessionRecording.file_key)))
    orphan_bytes = 0
    for path in directory().glob("*.sgrec"):
        if path.stem not in known:
            if path.stat().st_mtime < time.time() - 3600:
                path.unlink()
            else:
                orphan_bytes += path.stat().st_size
    db.flush()
    return orphan_bytes


def cleanup():
    with SessionLocal() as db:
        storage_lock(db)
        _cleanup(db)
        db.commit()


async def run_io(function, *args):
    # Keep the per-recorder lock until a cancelled pump's filesystem write ends.
    task = asyncio.create_task(asyncio.to_thread(function, *args))
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        await task
        raise


class Recorder:
    def __init__(self, ticket_id, protocol="ssh"):
        if protocol not in {"ssh", "rdp"}:
            raise ValueError("Unsupported recording format")
        self.protocol = protocol
        self.ticket_id = ticket_id
        self.file_key = uuid4().hex
        self.file = None
        self.started = False
        self.sequence = 0
        self.bytes = 0
        self.events = 0
        self.digest = hashlib.sha256()
        self.lock = asyncio.Lock()
        self.limited = False
        self.failed = False
        self.started_mono = 0.0
        self.fernet = None

    def _token(self, kind, data, elapsed):
        payload = {"session": self.ticket_id, "seq": self.sequence, "t": elapsed, "type": kind, "data": data}
        return self.fernet.encrypt(json.dumps(payload, separators=(",", ":")).encode()) + b"\n"

    def _write(self, token):
        if self.file.write(token) != len(token):
            raise OSError("Incomplete recording write")
        self.digest.update(token)
        self.bytes += len(token)
        self.sequence += 1

    def _start(self):
        path = None
        try:
            self.fernet = cipher()
            with SessionLocal() as db:
                storage_lock(db)
                orphan_bytes = _cleanup(db)
                allocated = db.scalar(select(func.coalesce(func.sum(case(
                    (SessionRecording.status.in_(["recording", "interrupted"]), SessionRecording.reserved_bytes),
                    else_=SessionRecording.size_bytes)), 0)))
                if allocated + orphan_bytes + settings.recording_max_bytes > settings.recording_total_bytes:
                    raise RecordingUnavailable("Recording storage capacity reached")
                ticket = db.get(TerminalTicket, self.ticket_id)
                actor = db.get(AuthSession, ticket.session_id)
                started_at = now()
                row = SessionRecording(ticket_id=self.ticket_id, file_key=self.file_key,
                    expires_at=started_at + timedelta(days=settings.recording_retention_days),
                    reserved_bytes=settings.recording_max_bytes)
                db.add(row)
                db.flush()
                path = path_for(self.file_key)
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                self.file = os.fdopen(fd, "wb", buffering=0)
                self.started_mono = time.monotonic()
                self._write(self._token("header", {"version": 1, "width": 1280 if self.protocol == "rdp" else 100,
                                                  "height": 720 if self.protocol == "rdp" else 30, "protocol": self.protocol,
                                                  "started_at": started_at.isoformat()}, 0))
                audit(db, "recording.start", actor.user_id, ticket.vm_id, ticket.session_id,
                      details={"terminal_id": self.ticket_id})
                db.commit()
                self.started = True
        except Exception as error:
            if self.file:
                self.file.close()
                self.file = None
            if path:
                path.unlink(missing_ok=True)
            if isinstance(error, RecordingUnavailable):
                raise
            raise RecordingUnavailable("Recording storage could not be opened") from None

    async def start(self):
        await run_io(self._start)

    def _append(self, kind, data):
        elapsed = round(time.monotonic() - self.started_mono, 6)
        token = self._token(kind, data, elapsed)
        if self.events >= settings.recording_max_events or self.bytes + len(token) + END_RESERVE > settings.recording_max_bytes:
            self.limited = True
            raise RecordingLimit()
        try:
            self._write(token)
            self.events += 1
        except OSError:
            self.failed = True
            raise RecordingUnavailable("Recording write failed") from None

    async def output(self, data):
        async with self.lock:
            await run_io(self._append, "o", base64.b64encode(data).decode())

    async def resize(self, cols, rows):
        async with self.lock:
            await run_io(self._append, "r", [cols, rows])

    def _finish(self, outcome):
        if not self.started or self.file is None:
            return
        duration = max(0, math.ceil((time.monotonic() - self.started_mono) * 1000))
        try:
            if not self.failed:
                self._write(self._token("end", {"events": self.events, "limited": self.limited, "outcome": outcome}, duration / 1000))
                os.fsync(self.file.fileno())
        except OSError:
            self.failed = True
        finally:
            self.file.close()
            self.file = None
        with SessionLocal() as db:
            storage_lock(db)
            row = db.get(SessionRecording, self.ticket_id)
            row.status = "failed" if self.failed else "truncated" if self.limited else "ready"
            row.ended_at = now()
            row.size_bytes = path_for(self.file_key).stat().st_size
            row.reserved_bytes = 0
            row.event_count = self.events
            row.duration_ms = duration
            row.sha256 = self.digest.hexdigest()
            ticket = db.get(TerminalTicket, self.ticket_id)
            actor = db.get(AuthSession, ticket.session_id)
            audit(db, "recording.finish", actor.user_id, ticket.vm_id, ticket.session_id,
                outcome="failed" if self.failed else "limited" if self.limited else "success",
                details={"terminal_id": self.ticket_id, "status": row.status})
            db.commit()

    async def finish(self, outcome):
        async with self.lock:
            await run_io(self._finish, outcome)


def load_recording(row):
    if row.status not in {"ready", "truncated", "interrupted"}:
        raise RecordingUnavailable("Recording is not available for playback")
    path = path_for(row.file_key)
    # Historical limits are recorded in actual file size. Never trust an unbounded file.
    limit = min(max(row.size_bytes, 16384), 128 * 1024 * 1024)
    if not path.is_file() or path.is_symlink() or path.stat().st_size > limit:
        raise RecordingUnavailable("Recording file is missing or exceeds its recorded size")
    raw = path.read_bytes()
    if row.sha256 and hashlib.sha256(raw).hexdigest() != row.sha256:
        raise RecordingUnavailable("Recording integrity check failed")
    events = []
    header = None
    ended = False
    elapsed = 0.0
    fernet = cipher()
    try:
        for sequence, token in enumerate(raw.splitlines()):
            item = json.loads(fernet.decrypt(token))
            if item["seq"] != sequence or item["session"] != row.ticket_id or item["t"] < elapsed or ended:
                raise ValueError()
            elapsed = item["t"]
            kind, data = item["type"], item["data"]
            if sequence == 0:
                if kind != "header" or data["version"] != 1 or data.get("protocol", "ssh") not in {"ssh", "rdp"}:
                    raise ValueError()
                expected = (1280, 720) if data.get("protocol") == "rdp" else (100, 30)
                if (data["width"], data["height"]) != expected:
                    raise ValueError()
                header = data
            elif kind == "o":
                base64.b64decode(data, validate=True)
                events.append([elapsed, kind, data])
            elif kind == "r":
                if len(data) != 2 or any(type(value) is not int for value in data) or not (1 <= data[0] <= 500 and 1 <= data[1] <= 300):
                    raise ValueError()
                events.append([elapsed, kind, data])
            elif kind == "end":
                if data["events"] != len(events):
                    raise ValueError()
                ended = True
            else:
                raise ValueError()
        if not header or (row.status != "interrupted" and (not ended or row.event_count != len(events))):
            raise ValueError()
    except (InvalidToken, ValueError, KeyError, TypeError):
        raise RecordingUnavailable("Recording integrity check failed") from None
    return {"session_id": row.ticket_id, "width": header["width"], "height": header["height"],
        "protocol": header.get("protocol", "ssh"), "started_at": header["started_at"],
        "duration": max(row.duration_ms / 1000, elapsed), "status": row.status,
        "partial": row.status in {"truncated", "interrupted"}, "events": events,
        "recorded": "desktop-display" if header.get("protocol") == "rdp" else "terminal-output-and-resizes",
        "expires_at": row.expires_at.isoformat()}
