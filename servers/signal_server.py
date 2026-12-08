"""Untrusted rendezvous server and UDP reflector.

Nothing here is relied on for security. Registration signatures only stop
casual ID squatting.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import logging
import os
import time
from collections import deque

from p2psf.identity import peer_id_for, verify_signature
from p2psf.netio import (REFLECT_REQUEST, REFLECT_REQUEST_LEN, REFLECT_RESPONSE, pack_addr)
from p2psf.signaling_client import MAX_LINE, REGISTER_CONTEXT

from . import evil as evil_mod

log = logging.getLogger("signal")


class _Reflector(asyncio.DatagramProtocol):
    def __init__(self, server: "SignalServer"):
        self.server = server
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if len(data) != REFLECT_REQUEST_LEN or not data.startswith(REFLECT_REQUEST):
            return
        observed = addr[:2]
        if self.server.evil:
            observed = self.server.evil.reflect(observed)
        self.transport.sendto(REFLECT_RESPONSE + data[4:16] + pack_addr(observed), addr)


class SignalServer:
    def __init__(self, host: str = "127.0.0.1", port: int = 0, evil=None,
                 queue_ttl: float = 60.0, rate: float = 50.0, burst: int = 100):
        self.host, self.port = host, port
        self.evil = evil
        self.queue_ttl = queue_ttl
        self.rate, self.burst = rate, burst
        self._clients: dict[str, asyncio.StreamWriter] = {}
        self._queues: dict[str, deque] = {}
        self._connections: set[asyncio.StreamWriter] = set()
        self._server: asyncio.Server | None = None
        self._udp: asyncio.DatagramTransport | None = None

    async def start(self) -> None:
        if self.port != 0:
            self._server = await asyncio.start_server(
                self._handle, self.host, self.port, limit=MAX_LINE)
            try:
                # The reflector shares the port number (UDP).
                self._udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                    lambda: _Reflector(self), local_addr=(self.host, self.port))
            except OSError:
                self._server.close()
                await self._server.wait_closed()
                self._server = None
                raise
        else:
            loop = asyncio.get_running_loop()
            discarded: list[asyncio.DatagramTransport] = []
            try:
                for attempt in range(32):
                    udp, _ = await loop.create_datagram_endpoint(
                        lambda: _Reflector(self), local_addr=(self.host, 0))
                    bound_port = udp.get_extra_info("sockname")[1]
                    try:
                        self._server = await asyncio.start_server(
                            self._handle, self.host, bound_port, limit=MAX_LINE)
                        self._udp = udp
                        self.port = bound_port
                        break
                    except OSError:
                        discarded.append(udp)
                        if attempt == 31:
                            raise
            finally:
                for udp in discarded:
                    udp.close()
        log.info("signaling (TCP) and reflector (UDP) on %s:%d", self.host, self.port)

    @property
    def addr(self) -> tuple[str, int]:
        return (self.host, self.port)

    async def stop(self) -> None:
        if self._udp:
            self._udp.close()
        if self._server:
            self._server.close()
        for writer in list(self._connections):
            writer.close()
        if self._server:
            await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self._connections.add(writer)
        peer_id = None
        try:
            nonce = os.urandom(32)
            self._write(writer, {"type": "challenge", "nonce": nonce.hex()})
            msg = json.loads(await asyncio.wait_for(reader.readline(), 10))
            public = bytes.fromhex(msg["pubkey"])
            if (msg["type"] != "register" or msg["peer_id"] != peer_id_for(public)
                    or not verify_signature(public, bytes.fromhex(msg["sig"]),
                                            REGISTER_CONTEXT + nonce)):
                self._write(writer, {"type": "error", "error": "bad registration"})
                return
            peer_id = msg["peer_id"]
            self._clients[peer_id] = writer
            self._write(writer, {"type": "registered"})
            log.info("registered %s", peer_id)
            self._flush_queue(peer_id)
            await self._serve(peer_id, reader)
        except (ValueError, KeyError, TypeError, AttributeError, ConnectionError, TimeoutError,
                RecursionError):
            log.debug("dropping connection", exc_info=True)
        finally:
            if peer_id and self._clients.get(peer_id) is writer:
                del self._clients[peer_id]
            self._connections.discard(writer)
            writer.close()

    async def _serve(self, peer_id: str, reader: asyncio.StreamReader):
        tokens, last = float(self.burst), time.monotonic()
        while line := await reader.readline():
            now = time.monotonic()
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            last = now
            if tokens < 1:
                log.warning("rate limit: dropping message from %s", peer_id)
                continue
            tokens -= 1
            msg = json.loads(line)
            if msg.get("type") != "send":
                continue
            to, blob = msg["to"], msg["blob"]
            if not isinstance(to, str) or len(to) > 64 or not isinstance(blob, str):
                continue
            log.info("routing %d bytes %s -> %s", len(blob), peer_id[:8], to[:8])
            if self.evil:
                for sender, dest, data in self.evil.route(
                        peer_id, to, base64.b64decode(blob, validate=True)):
                    self._deliver(sender, dest, base64.b64encode(data).decode())
            else:
                self._deliver(peer_id, to, blob)

    def _deliver(self, sender: str, to: str, blob: str) -> None:
        message = {"type": "msg", "from": sender, "blob": blob}
        if writer := self._clients.get(to):
            self._write(writer, message)
            return
        self._expire()
        if len(self._queues) < 1000 or to in self._queues:
            queue = self._queues.setdefault(to, deque(maxlen=50))
            queue.append((time.monotonic() + self.queue_ttl, message))

    def _expire(self) -> None:
        now = time.monotonic()
        for key, queue in list(self._queues.items()):
            while queue and queue[0][0] < now:
                queue.popleft()
            if not queue:
                del self._queues[key]

    def _flush_queue(self, peer_id: str) -> None:
        self._expire()
        for _, message in self._queues.pop(peer_id, ()):
            self._write(self._clients[peer_id], message)

    @staticmethod
    def _write(writer: asyncio.StreamWriter, message: dict) -> None:
        if not writer.is_closing():
            writer.write(json.dumps(message).encode() + b"\n")


async def _amain(args) -> None:
    server = SignalServer(args.host, args.port, evil=evil_mod.SignalEvil.from_args(args))
    await server.start()
    await asyncio.Event().wait()


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="p2psf signaling server + reflector")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=7400, help="TCP and UDP port")
    evil_mod.add_signal_flags(parser)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    try:
        asyncio.run(_amain(args))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
