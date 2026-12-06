"""Isolated browser fixture. Run explicitly; never uses the application database."""
import asyncio
import base64
from datetime import timedelta
import os
import secrets
import struct
import tempfile
import zlib


def main():
    database_url = os.environ.get("DATABASE_URL", "postgresql+psycopg://securegate:test-only@127.0.0.1:54329/securegate_test")
    if not database_url.endswith("/securegate_test"):
        raise SystemExit("Browser fixture requires an isolated database named securegate_test")
    from cryptography.fernet import Fernet
    os.environ.update(DATABASE_URL=database_url, PUBLIC_ORIGIN="http://127.0.0.1:5174", COOKIE_SECURE="false",
                      RECORDING_ENABLED="true", RECORDING_ENCRYPTION_KEY=Fernet.generate_key().decode(),
                      RECORDING_DIR=tempfile.mkdtemp(prefix="securegate-replay-fixture-"))
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import text
    from app.db import Base, SessionLocal, engine, now
    from app.models import User, VM, AuthSession, TerminalTicket
    from app.security import hasher, digest
    from app.recording_store import Recorder
    from app.rdp import instruction
    from app.main import app
    import uvicorn

    assert engine.url.database == "securegate_test"
    Base.metadata.drop_all(engine)
    with engine.begin() as connection:
        connection.execute(text("DROP TABLE IF EXISTS alembic_version"))
    config = Config("backend/alembic.ini")
    config.set_main_option("script_location", "backend/migrations")
    command.upgrade(config, "head")
    with SessionLocal() as db:
        user = User(username="replay-admin", email="replay@test.invalid", role="admin", password_hash=hasher.hash("browser-test-password"))
        db.add(user)
        db.flush()
        vm = VM(hostname="image-stream-fixture", protocol="rdp", ip_address="192.0.2.30", port=3389,
                username="test", environment="test", credential_ref="test-only", host_key_type="",
                host_key_pem="", host_key_fingerprint="", rdp_cert_fingerprint=":".join(["AB"] * 32))
        db.add(vm)
        db.flush()
        auth = AuthSession(user_id=user.id, token_hash=digest(secrets.token_urlsafe(32)),
                           expires_at=now() + timedelta(hours=1), ip="127.0.0.1", user_agent="isolated replay fixture")
        db.add(auth)
        db.flush()
        ticket = TerminalTicket(token_hash=digest(secrets.token_urlsafe(32)), session_id=auth.id, vm_id=vm.id,
                                protocol="rdp", expires_at=now() + timedelta(seconds=30), consumed_at=now(),
                                lease_until=now() + timedelta(seconds=90))
        db.add(ticket)
        db.commit()
        ticket_id = ticket.id

    def chunk(kind, data):
        return struct.pack("!I", len(data)) + kind + data + struct.pack("!I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    # A real PNG, delivered as img/blob/end at different playback times.
    pixels = (b"\x00" + b"\xff\x00\x00\xff" * 2) * 2
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack("!IIBBBBB", 2, 2, 8, 6, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(pixels)) + chunk(b"IEND", b"")

    async def recording():
        recorder = Recorder(ticket_id, "rdp")
        await recorder.start()
        await recorder.output(instruction("size", 0, 640, 480).encode())
        await asyncio.sleep(.1)
        await recorder.output(instruction("img", 0, 12, 0, "image/png", 0, 0).encode())
        await asyncio.sleep(.4)
        await recorder.output(instruction("blob", 0, base64.b64encode(png).decode()).encode())
        await asyncio.sleep(.4)
        await recorder.output(instruction("end", 0).encode())
        await recorder.output(instruction("sync", 100).encode())
        await asyncio.sleep(.3)
        await recorder.finish("success")

    asyncio.run(recording())
    with SessionLocal() as db:
        db.get(TerminalTicket, ticket_id).ended_at = now()
        db.commit()
    uvicorn.run(app, host="127.0.0.1", port=18001, access_log=False, log_level="warning")


if __name__ == "__main__":
    main()
