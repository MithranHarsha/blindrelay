"""An in-process world: signal server, relay and two peers on localhost."""

import asyncio

import pytest

from p2psf.config import Config
from p2psf.identity import Identity, KnownPeers
from p2psf.peer import Peer
from servers.relay_server import RelayServer
from servers.signal_server import SignalServer


def fast_config(**overrides) -> Config:
    values = dict(
        handshake_timeout=3.0, tick=0.02, probe_schedule=(0.0, 0.05, 0.1, 0.2, 0.35, 0.55),
        direct_timeout=0.8, nomination_grace=0.05, keepalive_interval=0.1, probe_timeout=0.2,
        keepalive_max_missed=3, upgrade_interval=0.5, fresh_window=1.0, switch_retry=0.1)
    values.update(overrides)
    return Config(**values)


async def eventually(predicate, timeout=8.0, message="condition not reached"):
    deadline = asyncio.get_running_loop().time() + timeout
    while not predicate():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError(message)
        await asyncio.sleep(0.01)


class World:
    def __init__(self):
        self.peers: list[Peer] = []
        self.signal: SignalServer | None = None
        self.relay: RelayServer | None = None
        self.extra: list = []

    async def start(self, signal_evil=None, relay_evil=None, relay=True):
        self.signal = SignalServer(evil=signal_evil)
        await self.signal.start()
        if relay:
            self.relay = RelayServer(evil=relay_evil)
            await self.relay.start()
        return self

    async def peer(self, config=None, identity=None, **kwargs) -> Peer:
        peer = Peer(identity or Identity.generate(), self.signal.addr,
                    self.relay.addr if self.relay else None, config or fast_config(),
                    kwargs.pop("known_peers", KnownPeers()), bind_host="127.0.0.1", **kwargs)
        await peer.start()
        self.peers.append(peer)
        return peer

    async def pair(self, config_a=None, config_b=None):
        """Connected (alice, bob) peers with their sessions."""
        alice = await self.peer(config_a)
        bob = await self.peer(config_b or config_a)
        session_a = await alice.connect(bob.identity.peer_id)
        session_b = await bob.accept(3)
        await session_a.wait_connected(8)
        await session_b.wait_connected(8)
        return alice, bob, session_a, session_b

    async def stop(self):
        for peer in self.peers:
            await peer.close()
        for item in [*self.extra, self.signal, self.relay]:
            if item:
                await item.stop()


@pytest.fixture
async def world():
    instance = World()
    yield instance
    await instance.stop()


def active_type(session):
    return session.paths.active.type if session.paths.active else None


def block_direct(*peers, blocked=True):
    for peer in peers:
        peer.direct.blocked = blocked
