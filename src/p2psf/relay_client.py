"""TURN-like relay client and the relay wire protocol.

The relay is untrusted: everything passed through it is already sealed, and
its control messages can only affect availability.

    b"RL" | type | ...
      ALLOCATE  json{pubkey, ts, nonce, sig}     ALLOCATED json{nonce, token, ip, port, lifetime}
      REFRESH   token                            ERROR     json{error}
      PERMIT    token addr                       PERMITTED addr
      SEND      token addr payload               DATA      addr payload
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from typing import Callable

from .candidates import Addr
from .identity import Identity
from .netio import pack_addr, resolve, unpack_addr

log = logging.getLogger("p2psf.relay")

MAGIC = b"RL"
ALLOCATE, ALLOCATED, REFRESH, PERMIT, PERMITTED, SEND, DATA, ERROR = range(1, 9)
TOKEN_LEN = 16
ALLOCATE_CONTEXT = b"p2psf relay allocate"


def frame(kind: int, body: bytes) -> bytes:
    return MAGIC + bytes([kind]) + body


def allocate_message(identity: Identity, nonce: bytes, now: int) -> bytes:
    signed = ALLOCATE_CONTEXT + identity.public_bytes + now.to_bytes(8, "big") + nonce
    return frame(ALLOCATE, json.dumps({
        "pubkey": identity.public_bytes.hex(), "ts": now, "nonce": nonce.hex(),
        "sig": identity.sign(signed).hex(),
    }).encode())


class RelayTransport(asyncio.DatagramProtocol):
    """Behaves like a UDP socket whose public address lives on the relay."""

    kind = "relay"

    def __init__(self, identity: Identity, server: Addr,
                 on_datagram: Callable[["RelayTransport", bytes, Addr], None],
                 refresh_interval: float = 120.0):
        self.identity = identity
        self.server = server
        self._on_datagram = on_datagram
        self.refresh_interval = refresh_interval
        self._transport: asyncio.DatagramTransport | None = None
        self._token = b""
        self._nonce = b""
        self._allocated: asyncio.Future | None = None
        self._permissions: dict[Addr, bool] = {}  # address -> acknowledged
        self._task: asyncio.Task | None = None
        self.relayed_addr: Addr | None = None
        self.blocked = False
        self.closed = False

    async def open(self, attempts: int = 5, timeout: float = 0.5) -> Addr:
        loop = asyncio.get_running_loop()
        self.server = await resolve(self.server)
        self._transport, _ = await loop.create_datagram_endpoint(
            lambda: self, local_addr=("0.0.0.0", 0))
        self._allocated = loop.create_future()
        for _ in range(attempts):
            if self.closed or self._transport is None:
                break
            self._nonce = os.urandom(16)
            self._transport.sendto(
                allocate_message(self.identity, self._nonce, int(time.time())), self.server)
            try:
                self.relayed_addr = await asyncio.wait_for(
                    asyncio.shield(self._allocated), timeout)
                break
            except TimeoutError:
                continue
        else:
            self.close()
            raise ConnectionError("relay did not answer the allocation request")
        self._task = loop.create_task(self._maintain())
        return self.relayed_addr

    def permit(self, addr: Addr) -> None:
        if addr not in self._permissions and len(self._permissions) < 32:
            self._permissions[addr] = False
        self._send_control(PERMIT, pack_addr(addr))

    def sendto(self, data: bytes, addr: Addr) -> None:
        if not self.blocked:
            self._send_control(SEND, pack_addr(addr) + data)

    def _send_control(self, kind: int, body: bytes) -> None:
        if self._transport and not self.closed and self._token:
            self._transport.sendto(frame(kind, self._token + body), self.server)

    async def _maintain(self) -> None:
        last_refresh = time.monotonic()
        while True:
            await asyncio.sleep(0.2)
            for addr, acked in list(self._permissions.items()):
                if not acked:
                    self._send_control(PERMIT, pack_addr(addr))
            if time.monotonic() - last_refresh >= self.refresh_interval:
                last_refresh = time.monotonic()
                self._send_control(REFRESH, b"")
                for addr in self._permissions:
                    self._permissions[addr] = False

    def datagram_received(self, data: bytes, addr) -> None:
        if addr[:2] != self.server or len(data) < 3 or data[:2] != MAGIC or self.closed:
            return
        kind, body = data[2], data[3:]
        try:
            if kind == DATA and len(body) > 6:
                if not self.blocked:
                    self._on_datagram(self, body[6:], unpack_addr(body[:6]))
            elif kind == PERMITTED and len(body) == 6:
                if unpack_addr(body) in self._permissions:
                    self._permissions[unpack_addr(body)] = True
            elif kind == ALLOCATED:
                msg = json.loads(body)
                if msg["nonce"] == self._nonce.hex() and not self._allocated.done():
                    self._token = bytes.fromhex(msg["token"])
                    self._allocated.set_result((str(msg["ip"]), int(msg["port"])))
            elif kind == ERROR:
                # Unauthenticated: log it, but never change paths because of it.
                log.warning("relay error: %s", str(json.loads(body)["error"])[:100])
        except (ValueError, KeyError, TypeError, OSError):
            log.debug("ignoring malformed relay message")

    def error_received(self, exc: Exception) -> None:
        log.debug("ignoring socket error: %s", exc)

    def close(self) -> None:
        self.closed = True
        if self._task:
            self._task.cancel()
        if self._transport:
            self._transport.close()
