"""Untrusted TURN-like UDP relay. It holds no keys and only forwards bytes."""

from __future__ import annotations

import argparse
import asyncio
import hmac
import json
import logging
import os
import time

from p2psf.identity import peer_id_for, verify_signature
from p2psf.netio import pack_addr, unpack_addr
from p2psf.relay_client import (ALLOCATE, ALLOCATE_CONTEXT, ALLOCATED, DATA, ERROR, MAGIC,
                                PERMIT, PERMITTED, REFRESH, SEND, TOKEN_LEN, frame)
from p2psf.replay import SeenCache

from . import evil as evil_mod

log = logging.getLogger("relay")


class Allocation(asyncio.DatagramProtocol):
    def __init__(self, relay: "RelayServer", client, peer_id: str):
        self.relay, self.client, self.peer_id = relay, client, peer_id
        self.token = os.urandom(TOKEN_LEN)
        self.transport: asyncio.DatagramTransport | None = None
        self.addr = None  # public relay transport address
        self.permissions: set = set()
        self.expires = time.monotonic() + relay.lifetime
        self.bytes_used = 0
        self._tokens = float(relay.burst_bytes)
        self._refilled = time.monotonic()

    def charge(self, size: int) -> bool:
        now = time.monotonic()
        self._tokens = min(self.relay.burst_bytes,
                           self._tokens + (now - self._refilled) * self.relay.rate_bytes)
        self._refilled = now
        if self._tokens < size or self.bytes_used + size > self.relay.max_bytes:
            self.relay.stats["quota_dropped"] += 1
            return False
        self._tokens -= size
        self.bytes_used += size
        return True

    def send(self, payload: bytes, dest) -> None:
        """Owner -> remote."""
        if dest not in self.permissions:
            self.relay.stats["unpermitted_dropped"] += 1
            return
        if not self.charge(len(payload)):
            return
        local = self.relay.local_allocation(dest)
        if local:  # both peers on this relay: no need to hairpin through a NAT
            local.datagram_received(payload, self.addr)
        else:
            self.transport.sendto(payload, dest)

    def datagram_received(self, data: bytes, addr) -> None:
        """Remote -> owner."""
        addr = addr[:2]
        if addr not in self.permissions:
            self.relay.stats["unpermitted_dropped"] += 1
            return
        if not self.charge(len(data)):
            return
        self.relay.forward(self, data, addr)


class RelayServer(asyncio.DatagramProtocol):
    def __init__(self, host: str = "127.0.0.1", port: int = 0, public_ip: str | None = None,
                 port_range: tuple[int, int] | None = None, lifetime: float = 600.0,
                 max_bytes: int = 1 << 30, rate_bytes: int = 2_000_000,
                 burst_bytes: int = 4_000_000, max_allocations: int = 200, evil=None,
                 allow: set[str] | None = None):
        self.host, self.port = host, port
        self.public_ip = public_ip or host
        self.port_range = port_range
        self.lifetime = lifetime
        self.max_bytes, self.rate_bytes, self.burst_bytes = max_bytes, rate_bytes, burst_bytes
        self.max_allocations = max_allocations
        self.evil = evil
        self.allow = allow  # peer IDs permitted to allocate (None = anyone)
        self.stats = {"forwarded": 0, "unpermitted_dropped": 0, "quota_dropped": 0,
                      "bad_requests": 0}
        self.taps: list = []  # observers of every forwarded payload (tests)
        self._allocations: dict = {}  # client addr -> Allocation
        self._nonces = SeenCache(300)
        self._transport: asyncio.DatagramTransport | None = None
        self._task: asyncio.Task | None = None
        self._pending: set = set()

    @property
    def addr(self) -> tuple[str, int]:
        return (self.public_ip, self.port)

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        self._transport, _ = await loop.create_datagram_endpoint(
            lambda: self, local_addr=(self.host, self.port))
        self.port = self._transport.get_extra_info("sockname")[1]
        self._task = loop.create_task(self._expire_loop())
        log.info("relay on %s:%d (advertising %s)", self.host, self.port, self.public_ip)

    async def stop(self) -> None:
        tasks = [t for t in (self._task, *self._pending) if t is not None]
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        for client in list(self._allocations):
            self._free(client)
        if self._transport:
            self._transport.close()

    async def _expire_loop(self):
        while True:
            await asyncio.sleep(min(1.0, self.lifetime / 4))
            now = time.monotonic()
            for client, alloc in list(self._allocations.items()):
                if alloc.expires < now:
                    log.info("allocation for %s expired", alloc.peer_id[:8])
                    self._free(client)

    def _free(self, client) -> None:
        alloc = self._allocations.pop(client, None)
        if alloc and alloc.transport:
            alloc.transport.close()

    def local_allocation(self, addr) -> Allocation | None:
        if addr[0] != self.public_ip:
            return None
        return next((a for a in self._allocations.values() if a.addr == addr), None)

    def forward(self, alloc: Allocation, payload: bytes, source) -> None:
        for tap in self.taps:
            tap(payload)
        deliveries = self.evil.mutate(payload, source) if self.evil else [(payload, source)]
        for data, src in deliveries:
            self.stats["forwarded"] += 1
            self._transport.sendto(frame(DATA, pack_addr(src) + data), alloc.client)

    def datagram_received(self, data: bytes, addr) -> None:
        addr = addr[:2]
        if len(data) < 3 or data[:2] != MAGIC:
            return
        kind, body = data[2], data[3:]
        if kind == ALLOCATE:
            task = asyncio.get_running_loop().create_task(self._allocate(body, addr))
            self._pending.add(task)
            task.add_done_callback(self._pending.discard)
            return
        alloc = self._allocations.get(addr)
        if (alloc is None or len(body) < TOKEN_LEN
                or not hmac.compare_digest(body[:TOKEN_LEN], alloc.token)):
            if len(data) >= 40:  # never larger than what provoked it
                self._error(addr, "unknown allocation")
            return
        rest = body[TOKEN_LEN:]
        if kind == REFRESH:
            alloc.expires = time.monotonic() + self.lifetime
        elif kind == PERMIT and len(rest) == 6:
            if len(alloc.permissions) < 32:
                alloc.permissions.add(unpack_addr(rest))
                self._transport.sendto(frame(PERMITTED, rest), addr)
        elif kind == SEND and len(rest) > 6:
            alloc.send(rest[6:], unpack_addr(rest[:6]))

    async def _allocate(self, body: bytes, client) -> None:
        try:
            msg = json.loads(body)
            public, nonce = bytes.fromhex(msg["pubkey"]), bytes.fromhex(msg["nonce"])
            now = msg["ts"]
            if type(now) is not int:
                raise ValueError("bad ts")
            signed = ALLOCATE_CONTEXT + public + now.to_bytes(8, "big") + nonce
            if (abs(time.time() - now) > 120 or len(nonce) != 16
                    or not verify_signature(public, bytes.fromhex(msg["sig"]), signed)
                    or not self._nonces.add(nonce)):
                raise ValueError("rejected")
        except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
            self.stats["bad_requests"] += 1
            self._error(client, "bad allocation request")
            return
        if self.allow is not None and peer_id_for(public) not in self.allow:
            self.stats["bad_requests"] += 1
            self._error(client, "not allowed")
            return
        self._free(client)
        from_same_ip = sum(1 for other in self._allocations if other[0] == client[0])
        if len(self._allocations) >= self.max_allocations or from_same_ip >= 32:
            self._error(client, "relay full")
            return
        alloc = Allocation(self, client, peer_id_for(public))
        loop = asyncio.get_running_loop()
        ports = range(self.port_range[0], self.port_range[1] + 1) if self.port_range else [0]
        for port in ports:
            try:
                alloc.transport, _ = await loop.create_datagram_endpoint(
                    lambda: alloc, local_addr=(self.host, port))
                break
            except OSError:
                continue
        else:
            self._error(client, "no free relay ports")
            return
        alloc.addr = (self.public_ip, alloc.transport.get_extra_info("sockname")[1])
        self._free(client)  # a concurrent request may have allocated meanwhile
        self._allocations[client] = alloc
        log.info("allocated %s:%d for %s", *alloc.addr, alloc.peer_id[:8])
        self._transport.sendto(frame(ALLOCATED, json.dumps({
            "nonce": nonce.hex(), "token": alloc.token.hex(), "ip": alloc.addr[0],
            "port": alloc.addr[1], "lifetime": self.lifetime}).encode()), client)

    def _error(self, addr, text: str) -> None:
        self._transport.sendto(frame(ERROR, json.dumps({"error": text}).encode()), addr)


async def _amain(args) -> None:
    port_range = tuple(int(p) for p in args.port_range.split("-")) if args.port_range else None
    server = RelayServer(args.host, args.port, public_ip=args.public_ip, port_range=port_range,
                         evil=evil_mod.RelayEvil.from_args(args),
                         allow=set(args.allow) if args.allow else None)
    await server.start()
    while True:
        await asyncio.sleep(30)
        log.info("stats %s", server.stats)


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="p2psf relay")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=7401)
    parser.add_argument("--public-ip", help="address peers should use (required with 0.0.0.0)")
    parser.add_argument("--port-range", help="allocation ports, e.g. 49000-49100")
    parser.add_argument("--allow", action="append", metavar="PEER_ID",
                        help="only these identities may allocate (repeatable)")
    evil_mod.add_relay_flags(parser)
    args = parser.parse_args(argv)
    if args.host == "0.0.0.0" and not args.public_ip:
        parser.error("--public-ip is required when listening on 0.0.0.0")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    try:
        asyncio.run(_amain(args))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
