import asyncio
import json
import time
import asyncssh
from starlette.websockets import WebSocketDisconnect
from .config import settings
from .credentials import OpenBaoStaticKeyProvider

MAX_FRAME = 65536

def pinned_hosts(vm):
    key = asyncssh.import_public_key(vm.host_key_pem)
    if key.get_algorithm() != vm.host_key_type or key.get_fingerprint() != vm.host_key_fingerprint:
        raise ValueError("Invalid host key pin")
    host = vm.ip_address if vm.port == 22 else f"[{vm.ip_address}]:{vm.port}"
    return asyncssh.import_known_hosts(f"{host} {key.export_public_key().decode().strip()}\n")

def resize_message(text):
    data = json.loads(text)
    if data.get("type") == "ping":
        return None
    if data.get("type") != "resize":
        raise ValueError("Unknown control message")
    cols, rows = data.get("cols"), data.get("rows")
    if type(cols) is not int or type(rows) is not int or not (1 <= cols <= 500 and 1 <= rows <= 300):
        raise ValueError("Invalid terminal size")
    return cols, rows

async def bridge(ws, vm, check_session, recorder=None):
    credential = await OpenBaoStaticKeyProvider().get(vm.credential_ref)
    tasks = []
    try:
        async with asyncssh.connect(vm.ip_address, port=vm.port, username=vm.username,
                client_keys=credential.client_keys, client_certs=credential.client_certs,
                known_hosts=pinned_hosts(vm), agent_path=None, config=None,
                login_timeout=15, connect_timeout=15) as conn:
            async with conn.create_process(term_type="xterm-256color", term_size=(100, 30), encoding=None) as process:
                if recorder:
                    await recorder.start()
                    await ws.send_json({"type": "recording", "active": True, "retention_days": settings.recording_retention_days})
                last_activity = time.monotonic()
                async def incoming():
                    nonlocal last_activity
                    while True:
                        message = await ws.receive()
                        if message["type"] == "websocket.disconnect":
                            return
                        payload = message.get("bytes")
                        if payload is not None:
                            if len(payload) > MAX_FRAME:
                                raise ValueError("Frame too large")
                            last_activity = time.monotonic()
                            process.stdin.write(payload)
                            await process.stdin.drain()
                        else:
                            text = message.get("text", "")
                            if len(text.encode()) > 1024:
                                raise ValueError("Control frame too large")
                            size = resize_message(text)
                            if size:
                                if recorder:
                                    await recorder.resize(*size)
                                process.change_terminal_size(*size)
                async def outgoing():
                    while chunk := await process.stdout.read(32768):
                        if recorder:
                            await recorder.output(chunk)
                        await ws.send_bytes(chunk)
                async def monitor():
                    started = time.monotonic()
                    while True:
                        await asyncio.sleep(5)
                        if time.monotonic() - last_activity > settings.terminal_idle_seconds:
                            raise TimeoutError("Terminal idle")
                        if time.monotonic() - started > settings.terminal_max_seconds or not await check_session():
                            raise PermissionError("Session expired")
                tasks = [asyncio.create_task(fn()) for fn in (incoming, outgoing, monitor)]
                done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    task.result()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        credential.client_keys.clear()
        credential.client_certs.clear()
