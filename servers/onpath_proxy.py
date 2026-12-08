"""Standalone on-path UDP attacker.

Sits between a peer and a target address. Make the target peer advertise the
proxy's address (``p2psf-peer ... --advertise PROXY``) so that direct traffic
crosses it.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import random

from p2psf import transport as t

from .evil import flip_random_bit, forged_packet

log = logging.getLogger("proxy")


class _Upstream(asyncio.DatagramProtocol):
    def __init__(self, proxy: "OnPathProxy", client):
        self.proxy, self.client = proxy, client
        self.transport = None
        self.backlog: list[bytes] = []

    def connection_made(self, transport):
        self.transport = transport
        for data in self.backlog:
            transport.sendto(data, self.proxy.target)

    def datagram_received(self, data, addr):
        self.proxy.relay_back(data, self.client)


class _Sink(asyncio.DatagramProtocol):
    """The attacker's second socket, used for source address spoofing."""

    def __init__(self):
        self.transport = None
        self.received: list[bytes] = []

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.received.append(data)  # swallow: a hijack would only black-hole


class OnPathProxy(asyncio.DatagramProtocol):
    def __init__(self, target, host: str = "127.0.0.1", port: int = 0, drop: bool = False,
                 flip_bits: float = 0.0, replay: bool = False, inject_switch: bool = False,
                 redirect: bool = False, seed: int | None = None):
        self.target, self.host, self.port = target, host, port
        self.drop, self.flip_bits, self.replay = drop, flip_bits, replay
        self.inject_switch, self.redirect = inject_switch, redirect
        self.rng = random.Random(seed)
        self.captured: list[bytes] = []  # client -> target packets
        self.attacks = 0
        self.sink = _Sink()
        self._upstreams: dict = {}
        self._transport = None
        self._tasks: set = set()

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        self._transport, _ = await loop.create_datagram_endpoint(
            lambda: self, local_addr=(self.host, self.port))
        self.port = self._transport.get_extra_info("sockname")[1]
        await loop.create_datagram_endpoint(lambda: self.sink, local_addr=(self.host, 0))
        log.info("proxy %s:%d -> %s:%d", self.host, self.port, *self.target)

    @property
    def addr(self):
        return (self.host, self.port)

    async def stop(self) -> None:
        for upstream in self._upstreams.values():
            if upstream.transport:
                upstream.transport.close()
        for transport in (self._transport, self.sink.transport):
            if transport:
                transport.close()

    def datagram_received(self, data, addr):
        addr = addr[:2]
        if self.drop:
            return
        upstream = self._upstreams.get(addr)
        if upstream is None:
            upstream = self._upstreams[addr] = _Upstream(self, addr)
            task = asyncio.get_running_loop().create_task(
                asyncio.get_running_loop().create_datagram_endpoint(
                    lambda: upstream, local_addr=(self.host, 0)))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
        self.captured.append(data)
        del self.captured[:-500]
        if upstream.transport is None:
            upstream.backlog.append(data)
            return
        if self.redirect and self.rng.random() < 0.3:
            # Race the genuine packet from a different source address.
            self.attacks += 1
            self.sink.transport.sendto(data, self.target)
        out = data
        if self.flip_bits and self.rng.random() < self.flip_bits:
            self.attacks += 1
            out = flip_random_bit(data, self.rng)
        upstream.transport.sendto(out, self.target)
        if self.replay and self.rng.random() < 0.5:
            self.attacks += 1
            upstream.transport.sendto(self.rng.choice(self.captured), self.target)
        if self.inject_switch and len(data) >= t.HEADER.size and self.rng.random() < 0.2:
            self.attacks += 1
            upstream.transport.sendto(
                forged_packet(data, self.rng.choice((t.PATH_SWITCH, t.CANDIDATES_UPDATE))),
                self.target)

    def relay_back(self, data: bytes, client) -> None:
        if not self.drop:
            self._transport.sendto(data, client)


async def _amain(args) -> None:
    host, _, port = args.target.rpartition(":")
    proxy = OnPathProxy((host, int(port)), args.host, args.port, drop=args.drop_direct,
                        flip_bits=args.flip_bits, replay=args.replay,
                        inject_switch=args.inject_switch, redirect=args.redirect)
    await proxy.start()
    if args.drop_after:
        await asyncio.sleep(args.drop_after)
        log.warning("ATTACK: dropping the direct path for %ss", args.drop_for)
        proxy.drop = True
        await asyncio.sleep(args.drop_for)
        log.warning("direct path restored")
        proxy.drop = False
    await asyncio.Event().wait()


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="p2psf on-path attacker")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=7402)
    parser.add_argument("--target", required=True, help="ip:port of the real peer socket")
    parser.add_argument("--drop-direct", action="store_true", help="drop everything")
    parser.add_argument("--drop-after", type=float, help="start dropping after N seconds")
    parser.add_argument("--drop-for", type=float, default=15.0)
    parser.add_argument("--flip-bits", type=float, nargs="?", const=0.2, default=0.0)
    parser.add_argument("--replay", action="store_true")
    parser.add_argument("--inject-switch", action="store_true")
    parser.add_argument("--redirect", action="store_true")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    try:
        asyncio.run(_amain(args))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
