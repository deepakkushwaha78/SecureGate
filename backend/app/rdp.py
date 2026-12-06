"""Server-owned RDP handshake and bounded Guacamole display/input tunnel.

The browser can send input events only. Endpoints, certificates, credentials and
all plugin options are chosen here, never from browser instructions.
"""
import asyncio
import codecs
from collections import deque
from contextlib import suppress
import time
from uuid import uuid4
from .config import settings
from .credentials import OpenBaoRDPProvider
from .machine_identity import rdp_fingerprint

MAX_INPUT = 65536
MAX_DISPLAY = 2 * 1024 * 1024


class RDPRejected(Exception):
    pass


def instruction(*elements):
    return ",".join(f"{len(str(value))}.{value}" for value in elements) + ";"


class Parser:
    def __init__(self, limit=MAX_DISPLAY):
        self.buffer = ""
        self.limit = limit

    def feed(self, text):
        self.buffer += text
        if len(self.buffer.encode("utf-8")) > self.limit:
            raise ValueError("Guacamole instruction exceeds limit")
        result = []
        while self.buffer:
            elements = []
            pos = 0
            while True:
                dot = self.buffer.find(".", pos)
                if dot < 0:
                    if len(self.buffer) - pos > 7 or not self.buffer[pos:].isascii() or (self.buffer[pos:] and not self.buffer[pos:].isdigit()):
                        raise ValueError("Invalid Guacamole length")
                    return result
                prefix = self.buffer[pos:dot]
                if not prefix or len(prefix) > 7 or not prefix.isascii() or not prefix.isdigit():
                    raise ValueError("Invalid Guacamole length")
                size = int(prefix)
                if size > self.limit:
                    raise ValueError("Guacamole element exceeds limit")
                end = dot + 1 + size
                if end >= len(self.buffer):
                    return result
                elements.append(self.buffer[dot + 1:end])
                if len(elements) > 256 or self.buffer[end] not in {",", ";"}:
                    raise ValueError("Invalid Guacamole instruction")
                pos = end + 1
                if self.buffer[end] == ";":
                    result.append(elements)
                    self.buffer = self.buffer[pos:]
                    break
        return result


class Reader:
    def __init__(self, stream):
        self.stream = stream
        self.parser = Parser()
        self.decoder = codecs.getincrementaldecoder("utf-8")("strict")
        self.queue = deque()

    async def read(self):
        while not self.queue:
            data = await self.stream.read(32768)
            if not data:
                if self.parser.buffer or self.decoder.decode(b"", final=True):
                    raise ValueError("Incomplete Guacamole instruction")
                raise EOFError()
            self.queue.extend(self.parser.feed(self.decoder.decode(data)))
        return self.queue.popleft()


def number(value, low, high):
    if not value.isascii() or not value.isdigit() or len(value) > 16:
        raise ValueError("Invalid input event")
    parsed = int(value)
    if not low <= parsed <= high:
        raise ValueError("Input event out of bounds")
    return parsed


def input_event(parts):
    """Return whether an allowed instruction counts as human input activity."""
    opcode, *args = parts
    if opcode == "mouse" and len(args) == 3:
        number(args[0], 0, 16384); number(args[1], 0, 16384); number(args[2], 0, 31)
        return True
    if opcode == "key" and len(args) == 2:
        number(args[0], 0, 0x1FFFFFFF); number(args[1], 0, 1)
        return True
    if opcode == "size" and len(args) == 2:
        width = number(args[0], 64, 4096); height = number(args[1], 64, 2160)
        if width * height > 8 * 1024 * 1024:
            raise ValueError("Desktop size exceeds limit")
        return False
    if opcode == "sync" and len(args) == 1:
        number(args[0], 0, 2**53 - 1)
        return False
    if opcode == "ack" and len(args) == 3:
        number(args[0], 0, 65535); number(args[2], 0, 65535)
        if len(args[1]) > 256:
            raise ValueError("Acknowledgement exceeds limit")
        return False
    if opcode in {"nop", "disconnect"} and not args:
        return False
    if opcode == "" and len(args) == 2 and args[0] == "ping":
        number(args[1], 0, 2**53 - 1)
        return False
    raise ValueError("Unsupported desktop input instruction")


async def bridge(ws, vm, check_session, recorder=None):
    if not settings.rdp_enabled:
        raise RDPRejected()
    credential = await OpenBaoRDPProvider().get(vm.credential_ref)
    writer = None
    tasks = []
    try:
        if not await check_session():
            raise PermissionError()
        async with asyncio.timeout(25):
            stream, writer = await asyncio.open_connection(settings.guacd_host, settings.guacd_port)
            reader = Reader(stream)
            writer.write(instruction("select", "rdp").encode())
            await writer.drain()
            args = await reader.read()
            if not args or args[0] != "args" or not {"hostname", "port", "username", "password", "security", "ignore-cert", "cert-tofu", "cert-fingerprints", "disable-copy", "disable-paste"} <= set(args[1:]):
                raise RDPRejected()
            options = {
                "hostname": vm.ip_address, "port": str(vm.port), "username": vm.username,
                "password": credential.password, "domain": vm.rdp_domain,
                "width": "1280", "height": "720", "dpi": "96", "timeout": "15",
                "security": "nla", "ignore-cert": "false", "cert-tofu": "false",
                "cert-fingerprints": "sha256:" + rdp_fingerprint(vm.rdp_cert_fingerprint),
                "disable-auth": "false", "disable-copy": "true", "disable-paste": "true",
                "enable-drive": "false", "enable-printing": "false", "enable-sftp": "false",
                "disable-download": "true", "disable-upload": "true",
                "disable-audio": "true", "enable-audio-input": "false", "enable-touch": "false",
                "resize-method": "display-update", "color-depth": "32", "server-layout": "en-us-qwerty",
                "enable-wallpaper": "false", "enable-theming": "false", "enable-font-smoothing": "true",
            }
            values = ["VERSION_1_5_0" if name.startswith("VERSION_") else options.get(name, "") for name in args[1:]]
            writer.write((instruction("size", 1280, 720, 96) + instruction("audio") + instruction("video")
                          + instruction("image", "image/png", "image/jpeg") + instruction("connect", *values)).encode())
            await writer.drain()
            # Keep the credential-bearing handshake entirely on the server side.
            options.clear(); values.clear(); credential.password = ""
            ready = await reader.read()
            if len(ready) != 2 or ready[0] != "ready":
                raise RDPRejected()
        if not await check_session():
            raise PermissionError()
        if recorder:
            await recorder.start()
        # Do not expose guacd's connection ID, which can be used for sharing.
        await ws.send_text(instruction("", str(uuid4())))
        last_activity = started = time.monotonic()

        async def incoming():
            nonlocal last_activity
            parser = Parser(MAX_INPUT)
            while True:
                message = await ws.receive()
                if message["type"] == "websocket.disconnect":
                    return
                text = message.get("text")
                if text is None or len(text.encode()) > MAX_INPUT:
                    raise ValueError("Invalid desktop frame")
                for parts in parser.feed(text):
                    if input_event(parts):
                        last_activity = time.monotonic()
                    if parts[0] == "":
                        await ws.send_text(instruction(*parts))
                    else:
                        writer.write(instruction(*parts).encode())
                        await writer.drain()
                    if parts[0] == "disconnect":
                        return

        async def outgoing():
            while True:
                try:
                    parts = await reader.read()
                except EOFError:
                    return
                # Error text and dynamic parameter requests can contain sensitive
                # data. Never forward these, clipboard streams or file channels.
                if parts[0] in {"error", "args", "argv", "required", "select", "connect", "ready", "clipboard", "file", "pipe", "audio", "video"}:
                    raise RDPRejected()
                text = instruction(*parts)
                if recorder:
                    await recorder.output(text.encode())
                await ws.send_text(text)
                if parts[0] == "disconnect":
                    return

        async def monitor():
            while True:
                await asyncio.sleep(5)
                if time.monotonic() - last_activity > settings.terminal_idle_seconds:
                    raise TimeoutError()
                if time.monotonic() - started > settings.terminal_max_seconds or not await check_session():
                    raise PermissionError()

        tasks = [asyncio.create_task(fn()) for fn in (incoming, outgoing, monitor)]
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        credential.password = ""
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if writer:
            writer.close()
            with suppress(Exception):
                await asyncio.wait_for(writer.wait_closed(), 3)
