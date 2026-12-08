"""The client: owns the sockets, runs handshakes, hosts one session."""

from __future__ import annotations

import asyncio
import logging
from collections import Counter

from . import transport as t
from .candidates import (HOST, RELAY, SRFLX, Addr, Candidate, local_ipv4_addresses)
from .config import Config
from .errors import HandshakeError, P2PError, PacketError
from .handshake import (MSG1, MSG2, MSG3, HandshakeResult, Initiator, Responder, message_type)
from .identity import PEER_ID_LEN, Identity, KnownPeers
from .netio import DirectTransport, resolve
from .pathmgr import PathManager
from .relay_client import RelayTransport
from .reliable import UNRELIABLE, Reliable
from .signaling_client import SignalingClient

log = logging.getLogger("p2psf.peer")

HANDSHAKE_BLOB, SESSION_BLOB = b"H", b"S"
DROP_COUNTERS = {"replay": "replay_dropped"}


class Session:
    def __init__(self, result: HandshakeResult, config: Config, counters: Counter, alias: str):
        self.result = result
        self.config = config
        self.counters = counters
        self.alias = alias
        self.peer_id = result.peer_id
        self.sas = result.sas
        self.channel = t.SecureChannel(
            result.keys, result.version, result.suite, counters,
            config.rekey_packets, config.rekey_seconds)
        self.paths = PathManager(self, config, controlling=result.is_initiator)
        self.messages: asyncio.Queue[bytes] = asyncio.Queue()
        self.reliable = Reliable(
            self.send_datagram_raw,
            self.messages.put_nowait,
            rtt_getter=lambda: self.paths.active.rtt if self.paths.active else None,
        )
        self.closed = asyncio.Event()
        self._connected = asyncio.Event()
        self._task: asyncio.Task | None = None

    def start(self, transports: list) -> None:
        self.paths.configure(transports, self.result.remote_candidates, self.result.remote_caps)
        self._task = asyncio.get_running_loop().create_task(self._run())

    async def _run(self) -> None:
        while not self.closed.is_set():
            try:
                self.paths.tick()
                if self.channel.rekey_due():
                    self.rekey()
                self.reliable.tick()
            except Exception:
                log.exception("session tick failed")
            await asyncio.sleep(self.config.tick)

    # --- application API -----------------------------------------------------

    async def wait_connected(self, timeout: float = 20.0) -> None:
        await asyncio.wait_for(self._connected.wait(), timeout)

    def send(self, data: bytes) -> None:
        """Reliable, ordered."""
        self.reliable.send(data)

    def send_datagram(self, data: bytes) -> bool:
        """Unreliable."""
        return self.send_datagram_raw(bytes([UNRELIABLE]) + data)

    async def recv(self, timeout: float | None = None) -> bytes:
        return await asyncio.wait_for(self.messages.get(), timeout)

    async def drain(self, timeout: float = 20.0) -> None:
        """Wait until every reliable message has been acknowledged."""
        async with asyncio.timeout(timeout):
            while self.reliable.unacked:
                await asyncio.sleep(0.01)

    def send_datagram_raw(self, payload: bytes) -> bool:
        path = self.paths.active
        if path is None or self.closed.is_set():
            return False
        if self.channel.rekey_due():  # a burst must not outrun the packet limit
            self.rekey()
        return self.paths.send(path, t.DATA, payload)

    def rekey(self) -> bool:
        if not (path := self.paths.active):
            return False
        self.paths.send_raw(path, self.channel.rekey())
        log.info("KEY_UPDATE sent; send epoch is now %d", self.channel.send_epoch)
        return True

    def on_path_active(self) -> None:
        self._connected.set()
        self.reliable.on_path_change()

    # --- network -------------------------------------------------------------

    def _open(self, data: bytes):
        try:
            return self.channel.open(data)
        except PacketError as exc:
            name = DROP_COUNTERS.get(exc.reason, exc.reason)
            self.counters[name] += 1
            count = self.counters[name]
            if count <= 3 or count % 100 == 0:
                log.warning("SECURITY: dropped packet (%s), total %d", exc.reason, count)
            return None

    def on_datagram(self, transport, data: bytes, addr: Addr) -> None:
        if self.closed.is_set() or (opened := self._open(data)) is None:
            return
        header, payload = opened
        self.counters["packets_received"] += 1
        path = self.paths.on_authenticated(transport, addr, len(data))
        if header.type == t.DATA:
            self.reliable.on_datagram(payload)
        elif header.type == t.CANDIDATES_UPDATE:
            self.paths.on_candidates_update(payload)
        elif header.type == t.CLOSE:
            log.info("peer closed the session")
            self.stop()
        elif header.type != t.KEY_UPDATE and path is not None:
            self.paths.handle(path, header, payload)

    def on_signaling_packet(self, data: bytes) -> None:
        if self.closed.is_set() or (opened := self._open(data)) is None:
            return
        header, payload = opened
        if header.type == t.CANDIDATES_UPDATE:
            self.paths.on_candidates_update(payload)

    def stop(self) -> None:
        self.closed.set()
        if self._task:
            self._task.cancel()

    async def close(self) -> None:
        if not self.closed.is_set() and (path := self.paths.active):
            self.paths.send(path, t.CLOSE, b"")
        self.stop()
        if self._task:
            await asyncio.gather(self._task, return_exceptions=True)

    def status(self) -> dict:
        active = self.paths.active
        return {
            "peer_id": self.peer_id,
            "sas": self.sas,
            "role": "controlling" if self.paths.controlling else "controlled",
            "active_path": str(active) if active else None,
            "active_type": active.type if active else None,
            "rtt_ms": round(active.rtt * 1000, 2) if active and active.rtt is not None else None,
            "packets_sent": self.counters["packets_sent"],
            "packets_received": self.counters["packets_received"],
            "replays_dropped": self.counters["replay_dropped"],
            "auth_failures": self.counters["auth_failure"],
            "key_epoch": {"send": self.channel.send_epoch, "recv": self.channel.recv_epoch},
            "unacked_messages": self.reliable.unacked,
            "paths": [{"path": str(p), "state": p.state.value,
                       "rtt_ms": round(p.rtt * 1000, 2) if p.rtt is not None else None}
                      for p in self.paths.paths.values()],
            "switches": list(self.paths.history),
        }


class Peer:
    def __init__(self, identity: Identity, signal: Addr, relay: Addr | None = None,
                 config: Config | None = None, known_peers: KnownPeers | None = None,
                 bind_host: str = "0.0.0.0", advertise: list[Addr] | None = None,
                 expect: str | None = None, port: int = 0):
        self.identity = identity
        self.config = config or Config()
        self.known = known_peers or KnownPeers()
        self.signal_addr, self.relay_addr = signal, relay
        self.bind_host = bind_host
        self.port = port  # fixed local UDP port for the first socket (0 = any)
        self.advertise = advertise  # replaces the direct candidates (testing/port forwards)
        if expect and not self.known.get(expect) and len(expect) != PEER_ID_LEN:
            raise P2PError(f"unknown alias '{expect}'; pass a 26-character peer ID the first time")
        self.expect = expect  # only accept this alias / peer ID
        self.counters: Counter = Counter()
        self.direct: DirectTransport | None = None
        self.relay: RelayTransport | None = None
        self.signaling = SignalingClient(identity, signal, self._on_signal)
        self.responder = Responder(identity, self.config)
        self.session: Session | None = None
        self.sessions: asyncio.Queue[Session] = asyncio.Queue()
        self.candidates: list[Candidate] = []
        self.on_error = None
        self._pending: tuple | None = None  # (Initiator, alias, future)
        self._rebinding = asyncio.Lock()
        self._watcher: asyncio.Task | None = None

    # --- lifecycle -----------------------------------------------------------

    async def start(self) -> None:
        await self._open_transports()
        try:
            await self.signaling.connect()
        except Exception:
            await self.close()
            raise
        if self.config.watch_interval and self.bind_host == "0.0.0.0":
            self._watcher = asyncio.get_running_loop().create_task(self._watch_network())

    def _local_addresses(self, signal_ip: str) -> list[str]:
        return local_ipv4_addresses([signal_ip])

    async def _watch_network(self) -> None:
        """Rebind when the machine's source addresses change (Wi-Fi <-> hotspot)."""
        signal_ip = (await resolve(self.signal_addr))[0]
        known = self._local_addresses(signal_ip)
        while True:
            await asyncio.sleep(self.config.watch_interval)
            current = self._local_addresses(signal_ip)
            if not current or current == known:
                continue  # offline: wait for a usable network
            log.info("local addresses changed: %s -> %s", known, current)
            try:
                await self.rebind()
                known = current
            except OSError as exc:
                log.warning("rebind failed, will retry: %s", exc)

    async def _open_transports(self) -> None:
        direct = DirectTransport(self._on_datagram)
        await direct.open(self.bind_host, self.port)
        self.direct = direct  # publish only once it is usable
        self.port = 0  # a rebind behaves like a new network: new port
        self.relay = None
        if self.relay_addr and self.config.allow_relay:
            relay = RelayTransport(self.identity, self.relay_addr, self._on_datagram,
                                   self.config.relay_refresh)
            try:
                await relay.open()
                self.relay = relay
            except (OSError, ConnectionError) as exc:
                log.warning("relay unavailable: %s", exc)
        self.candidates = await self._gather()
        log.info("candidates: %s", ", ".join(
            f"{c.type}:{c.ip}:{c.port}" for c in self.candidates) or "none")

    async def _gather(self) -> list[Candidate]:
        found: list[Candidate] = []

        def add(ctype: str, addr: Addr) -> None:
            if all(c.addr != addr for c in found):
                found.append(Candidate(ctype, addr[0], addr[1]))

        if self.config.allow_direct:
            if self.advertise is not None:
                for addr in self.advertise:
                    add(HOST, addr)
            else:
                signal_ip = (await resolve(self.signal_addr))[0]
                if self.config.host_candidates:
                    ips = ([self.bind_host] if self.bind_host != "0.0.0.0"
                           else local_ipv4_addresses([signal_ip]))
                    for ip in ips[:4]:
                        add(HOST, (ip, self.direct.port))
                observed = await self.direct.query_reflector(self.signal_addr)
                if observed:
                    add(SRFLX, observed)
        if self.relay:
            add(RELAY, self.relay.relayed_addr)
        return found

    @property
    def transports(self) -> list:
        return [x for x in (self.direct, self.relay) if x is not None]

    async def close(self) -> None:
        if self._watcher:
            self._watcher.cancel()
            await asyncio.gather(self._watcher, return_exceptions=True)
        if self.session:
            await self.session.close()
        await self.signaling.close()
        for transport in self.transports:
            transport.close()

    # --- connecting ----------------------------------------------------------

    async def connect(self, peer_id: str | None = None, alias: str | None = None) -> Session:
        """Handshake with a peer. ``alias`` selects (or creates) a TOFU pin."""
        if peer_id is None:
            entry = self.known.get(alias) if alias else None
            if not entry:
                raise HandshakeError("unknown_peer", "give a peer ID the first time")
            peer_id = entry["peer_id"]
        if len(peer_id) != PEER_ID_LEN:
            raise HandshakeError("unknown_peer", "peer IDs are 26 characters")
        initiator = Initiator(self.identity, peer_id, self.candidates, self.config)
        future = asyncio.get_running_loop().create_future()
        self._pending = (initiator, alias or peer_id, future)
        self.signaling.send(peer_id, HANDSHAKE_BLOB + initiator.msg1)
        try:
            return await asyncio.wait_for(future, self.config.handshake_timeout)
        except TimeoutError:
            raise HandshakeError("timeout", "no valid reply from the peer") from None
        finally:
            self._pending = None

    async def accept(self, timeout: float | None = None) -> Session:
        return await asyncio.wait_for(self.sessions.get(), timeout)

    def _establish(self, result: HandshakeResult, alias: str) -> Session:
        if self.session:
            self.session.stop()
        self.session = Session(result, self.config, self.counters, alias)
        self.session.start(self.transports)
        log.info("session established with %s (version %d, suite %d). SAS: %s",
                 result.peer_id, result.version, result.suite, result.sas)
        return self.session

    # --- inbound -------------------------------------------------------------

    def _on_datagram(self, transport, data: bytes, addr: Addr) -> None:
        if transport not in self.transports:
            return
        if self.session:
            self.session.on_datagram(transport, data, addr)
        else:
            self.counters["no_session"] += 1

    def _on_signal(self, claimed_sender: str, blob: bytes) -> None:
        kind, body = blob[:1], blob[1:]
        if kind == SESSION_BLOB:
            if self.session:
                self.session.on_signaling_packet(body)
        elif kind == HANDSHAKE_BLOB:
            self._on_handshake(claimed_sender, body)
        else:
            self.counters["malformed"] += 1

    def _on_handshake(self, claimed_sender: str, data: bytes) -> None:
        try:
            kind = message_type(data)
            if kind == MSG1:
                reply = self.responder.handle_msg1(data, self.candidates)
                # The sender name is only a routing hint; identity comes with msg3.
                self.signaling.send(claimed_sender, HANDSHAKE_BLOB + reply)
            elif kind == MSG2:
                if self._pending and claimed_sender != self._pending[0].target:
                    # Not security (the server can lie); keeps third parties from
                    # aborting our handshake.
                    raise HandshakeError("unexpected_message", "message 2 from someone else")
                self._on_msg2(data)
            elif kind == MSG3:
                self._on_msg3(data)
            else:
                raise HandshakeError("malformed", "unknown message type")
        except HandshakeError as exc:
            self._handshake_failed(exc)

    def _handshake_failed(self, exc: HandshakeError) -> None:
        self.counters[f"handshake_rejected_{exc.reason}"] += 1
        log.warning("SECURITY: handshake rejected: %s", exc)
        if self.on_error:
            self.on_error(exc)

    def _on_msg2(self, data: bytes) -> None:
        if not self._pending or self._pending[2].done():
            raise HandshakeError("unexpected_message", "unsolicited message 2 (replay?)")
        initiator, alias, future = self._pending
        try:
            msg3, result = initiator.handle_msg2(data)
            self.known.check_and_pin(alias, result.peer_public_key)  # before msg3
        except HandshakeError as exc:
            future.set_exception(exc)
            raise
        self.signaling.send(result.peer_id, HANDSHAKE_BLOB + msg3)
        future.set_result(self._establish(result, alias))

    def _on_msg3(self, data: bytes) -> None:
        result = self.responder.handle_msg3(data)
        alias = self.expect or result.peer_id
        if (self.expect and not self.known.get(self.expect) and len(self.expect) == PEER_ID_LEN
                and result.peer_id != self.expect):
            raise HandshakeError("identity_mismatch", "not the peer we are waiting for")
        self.known.check_and_pin(alias, result.peer_public_key)
        if (self.session and not self.session.closed.is_set()
                and self.session.peer_id != result.peer_id):
            raise HandshakeError("busy", "already in a session with another peer")
        self.sessions.put_nowait(self._establish(result, alias))

    # --- network change ------------------------------------------------------

    async def rebind(self) -> None:
        """New sockets (as after switching networks); the session survives."""
        async with self._rebinding:
            await self._rebind()

    async def _rebind(self) -> None:
        for transport in self.transports:
            transport.close()
        self.signaling.reconnect()
        await self._open_transports()
        log.info("network change: sockets rebound")
        session = self.session
        if not session or session.closed.is_set():
            return
        session.paths.local_network_changed(self.transports)
        self.announce_candidates(network_change=True)

    def announce_candidates(self, network_change: bool = False) -> None:
        """Send an authenticated CANDIDATES_UPDATE by every available route."""
        session = self.session
        if not session:
            return
        payload = session.paths.encode_candidates_update(self.candidates, network_change)
        self.signaling.send(session.peer_id,
                            SESSION_BLOB + session.channel.seal(t.CANDIDATES_UPDATE, payload))
        if path := session.paths.active:
            session.paths.send(path, t.CANDIDATES_UPDATE, payload)
