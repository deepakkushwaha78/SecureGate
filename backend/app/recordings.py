"""Admin-only playback, export and deletion. Every read is audited."""
import asyncio
import json
import logging
from contextlib import asynccontextmanager, suppress
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import select
from .audit import audit
from .config import settings
from .db import get_db, now
from .models import SessionRecording, TerminalTicket
from .security import admin, identity
from .recording_store import RecordingUnavailable, cipher, directory, cleanup, path_for, load_recording, storage_lock

router = APIRouter()


@asynccontextmanager
async def recording_lifespan(app):
    task = None
    if settings.recording_enabled:
        cipher()
        directory()
        async def maintain():
            while True:
                try:
                    await asyncio.to_thread(cleanup)
                except Exception:
                    # Admission also performs maintenance and fails closed on storage errors.
                    logging.getLogger("securegate.recordings").warning("Recording retention cleanup failed")
                await asyncio.sleep(60)
        task = asyncio.create_task(maintain())
    try:
        yield
    finally:
        if task:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task


@router.get("/api/terminal/policy")
def policy(who=Depends(identity)):
    return {"recording_enabled": settings.recording_enabled,
            "retention_days": settings.recording_retention_days, "capture": "terminal output or desktop display; no input events",
            "rdp_enabled": settings.rdp_enabled}


def find(db, session_id):
    row = db.get(SessionRecording, session_id)
    if not row:
        raise HTTPException(404, "No recording exists for this session")
    if row.status in {"expired", "deleted"} or row.expires_at <= now():
        raise HTTPException(410, "This recording has expired or was deleted")
    if row.status == "recording":
        raise HTTPException(409, "Recording is still active; replay is available after the session ends")
    return row


def content(db, session_id, request, who, action):
    row = find(db, session_id)
    ticket = db.get(TerminalTicket, session_id)
    try:
        data = load_recording(row)
    except (RecordingUnavailable, OSError):
        audit(db, action, who[0].id, ticket.vm_id, ticket.session_id,
              ip=request.client.host if request.client else "", outcome="unavailable", details={"terminal_id": session_id})
        db.commit()
        raise HTTPException(409, "Recording unavailable: its file, encryption key, or integrity check could not be verified")
    audit(db, action, who[0].id, ticket.vm_id, ticket.session_id,
          ip=request.client.host if request.client else "", details={"terminal_id": session_id})
    db.commit()
    return data


@router.get("/api/admin/recordings/{session_id}")
def playback(session_id: int, request: Request, who=Depends(admin), db=Depends(get_db)):
    return content(db, session_id, request, who, "recording.view")


@router.get("/api/admin/recordings/{session_id}/download")
def download(session_id: int, request: Request, who=Depends(admin), db=Depends(get_db)):
    data = content(db, session_id, request, who, "recording.download")
    return Response(json.dumps(data, separators=(",", ":")), media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="securegate-session-{session_id}.json"', "Cache-Control": "no-store"})


@router.delete("/api/admin/recordings/{session_id}", status_code=204)
def remove(session_id: int, request: Request, who=Depends(admin), db=Depends(get_db)):
    storage_lock(db)
    row = db.scalar(select(SessionRecording).where(SessionRecording.ticket_id == session_id).with_for_update())
    if not row:
        raise HTTPException(404, "Recording not found")
    if row.status == "recording":
        raise HTTPException(409, "End the terminal session before deleting its recording")
    try:
        path_for(row.file_key).unlink(missing_ok=True)
    except OSError:
        raise HTTPException(503, "Recording storage is unavailable")
    row.status = "deleted"
    row.size_bytes = 0
    row.reserved_bytes = 0
    ticket = db.get(TerminalTicket, session_id)
    audit(db, "recording.delete", who[0].id, ticket.vm_id, ticket.session_id,
          ip=request.client.host if request.client else "", details={"terminal_id": session_id})
    db.commit()
