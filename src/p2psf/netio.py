"""The direct UDP socket, the reflector query and address encoding."""

from __future__ import annotations

import asyncio
import logging
import os
import socket
import struct
from typing import Callable

from .candidates import Addr

log = logging.getLogger("p2psf.net")

REFLECT_REQUEST = b"P2PR"
REFLECT_RESPONSE = b"P2PS"
REFLECT_REQUEST_LEN = 32  # longer than the response: no amplification


def pack_addr(addr: Addr) -> bytes:
    return socket.inet_aton(addr[0]) + struct.pack("!H", addr[1])


def unpack_addr(data: bytes) -> Addr:
    return socket.inet_ntoa(data[:4]), struct.unpack("!H", data[4:6])[0]


async def resolve(addr: Addr) -> Addr:
    infos = await asyncio.get_running_loop().getaddrinfo(
        addr[0], addr[1], family=socket.AF_INET, type=socket.SOCK_DGRAM)
    return infos[0][4][:2]


class DirectTransport(asyncio.DatagramProtocol):
    """UDP socket used for the reflector and for all direct paths.

    ``blocked`` and ``send_filter`` act as a local firewall between peers, used
    by tests and by the demo's /block-direct command.
    """

    kind = "direct"

    def __init__(self, on_datagram: Callable[["DirectTransport", bytes, Addr], None]):
        self._on_datagram = on_datagram
        self._transport: asyncio.DatagramTransport | None = None
        self._reflect: dict[bytes, tuple[Addr, asyncio.Future]] = {}
        self.blocked = False
        self.send_filter: Callable[[bytes, Addr], bool] | None = None
        self.closed = False

    @property
    def port(self) -> int:
        return self._transport.get_extra_info("sockname")[1]

    async def open(self, bind_host: str = "0.0.0.0", port: int = 0) -> None:
        loop = asyncio.get_running_loop()
        self._transport, _ = await loop.create_datagram_endpoint(
            lambda: self, local_addr=(bind_host, port))

    def sendto(self, data: bytes, addr: Addr) -> None:
        if self.closed or self.blocked or self._transport is None:
            return
        if self.send_filter and not self.send_filter(data, addr):
            return
        self._transport.sendto(data, addr)

    def datagram_received(self, data: bytes, addr) -> None:
        addr = addr[:2]
        if data.startswith(REFLECT_RESPONSE):
            self._handle_reflect(data, addr)
        elif not self.closed and not self.blocked:
            self._on_datagram(self, data, addr)

    def error_received(self, exc: Exception) -> None:
        # ICMP errors are unauthenticated: never act on them.
        log.debug("ignoring socket error: %s", exc)

    def _handle_reflect(self, data: bytes, addr: Addr) -> None:
        if len(data) != 22:
            return
        entry = self._reflect.get(data[4:16])
        if entry and entry[0] == addr and not entry[1].done():
            entry[1].set_result(unpack_addr(data[16:22]))

    async def query_reflector(self, server: Addr, attempts: int = 4,
                              timeout: float = 0.5) -> Addr | None:
        """Ask the server which address it sees. The answer is an unverified hint."""
        server = await resolve(server)
        txid = os.urandom(12)
        future = asyncio.get_running_loop().create_future()
        self._reflect[txid] = (server, future)
        request = (REFLECT_REQUEST + txid).ljust(REFLECT_REQUEST_LEN, b"\0")
        try:
            for _ in range(attempts):
                if self.closed or self._transport is None:
                    return None
                self._transport.sendto(request, server)
                try:
                    return await asyncio.wait_for(asyncio.shield(future), timeout)
                except TimeoutError:
                    continue
            return None
        finally:
            del self._reflect[txid]

    def close(self) -> None:
        self.closed = True
        if self._transport:
            self._transport.close()
