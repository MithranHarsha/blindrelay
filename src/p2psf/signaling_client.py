"""JSON-lines TCP client for the untrusted rendezvous server."""

from __future__ import annotations

import asyncio
import base64
import json
import logging
from collections import deque
from typing import Callable

from .candidates import Addr
from .identity import Identity

log = logging.getLogger("p2psf.signal")

REGISTER_CONTEXT = b"p2psf signal register"
MAX_LINE = 64 * 1024


class SignalingClient:
    def __init__(self, identity: Identity, server: Addr,
                 on_message: Callable[[str, bytes], None]):
        self.identity = identity
        self.server = server
        self._on_message = on_message
        self._writer: asyncio.StreamWriter | None = None
        self._task: asyncio.Task | None = None
        self._outbox: deque = deque(maxlen=20)  # held while disconnected

    async def connect(self) -> None:
        reader = await self._register()
        self._task = asyncio.get_running_loop().create_task(self._run(reader))

    async def _register(self) -> asyncio.StreamReader:
        reader, writer = await asyncio.open_connection(*self.server, limit=MAX_LINE)
        try:
            challenge = json.loads(await asyncio.wait_for(reader.readline(), 5))
            nonce = bytes.fromhex(challenge["nonce"])
            writer.write(json.dumps({
                "type": "register",
                "peer_id": self.identity.peer_id,
                "pubkey": self.identity.public_bytes.hex(),
                "sig": self.identity.sign(REGISTER_CONTEXT + nonce).hex(),
            }).encode() + b"\n")
            reply = json.loads(await asyncio.wait_for(reader.readline(), 5))
            if reply.get("type") != "registered":
                raise ConnectionError("signaling registration refused")
        except (ValueError, KeyError, TypeError, AttributeError, TimeoutError) as exc:
            writer.close()
            raise ConnectionError("signaling registration failed") from exc
        self._writer = writer
        while self._outbox:
            writer.write(self._outbox.popleft())
        return reader

    async def _run(self, reader: asyncio.StreamReader) -> None:
        backoff = 0.2
        while True:
            try:
                while line := await reader.readline():
                    self._dispatch(line)
            except (ConnectionError, ValueError):
                pass
            self._writer = None
            log.info("signaling connection lost; reconnecting")
            while True:
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 5.0)
                try:
                    reader = await self._register()
                    backoff = 0.2
                    break
                except (OSError, ConnectionError):
                    continue

    def _dispatch(self, line: bytes) -> None:
        try:
            msg = json.loads(line)
            if msg.get("type") != "msg":
                return
            sender, blob = str(msg["from"])[:64], base64.b64decode(msg["blob"], validate=True)
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            log.warning("ignoring malformed signaling message")
            return
        try:
            self._on_message(sender, blob)  # "sender" is the server's claim only
        except Exception:
            log.exception("error handling signaling message")

    def send(self, to: str, blob: bytes) -> None:
        line = json.dumps(
            {"type": "send", "to": to, "blob": base64.b64encode(blob).decode()}
        ).encode() + b"\n"
        if self._writer is None or self._writer.is_closing():
            self._outbox.append(line)
        else:
            self._writer.write(line)

    def reconnect(self) -> None:
        """Drop the TCP connection (it may be bound to a network we have left)."""
        writer, self._writer = self._writer, None
        if writer:
            writer.transport.abort()

    async def close(self) -> None:
        if self._task:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
        if self._writer:
            self._writer.close()
