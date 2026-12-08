"""Random and mutated input: no crash, no acceptance. Seeded, so reproducible."""

import json
import random

import pytest

from p2psf import transport as t
from p2psf.candidates import parse_candidates
from p2psf.config import Config
from p2psf.errors import HandshakeError, PacketError, ParseError
from p2psf.handshake import Initiator, Responder
from p2psf.identity import Identity
from p2psf.peer import Peer, Session

from helpers import channel_pair, run_handshake

ITERATIONS = 3000


def mutate(rng: random.Random, data: bytes) -> bytes:
    out = bytearray(data)
    for _ in range(rng.randint(1, 4)):
        choice = rng.randrange(6)
        if choice == 0 and out:
            out[rng.randrange(len(out))] ^= 1 << rng.randrange(8)
        elif choice == 1:
            out = out[: rng.randrange(len(out) + 1)]
        elif choice == 2:
            out += rng.randbytes(rng.randint(1, 40))
        elif choice == 3 and out:
            del out[rng.randrange(len(out))]
        elif choice == 4:
            out.insert(rng.randrange(len(out) + 1), rng.randrange(256))
        elif out:
            start = rng.randrange(len(out))
            out[start:start + 8] = rng.randbytes(8)
    return bytes(out)


def random_json(rng: random.Random, depth: int = 0):
    scalar = [None, True, False, -1, 0, 1, 2**70, 1.5, "", "00" * 32, "zz", "host", "1.2.3.4"]
    if depth > 2 or rng.random() < 0.6:
        return rng.choice(scalar)
    if rng.random() < 0.5:
        return [random_json(rng, depth + 1) for _ in range(rng.randrange(4))]
    keys = ["seq", "switch_seq", "candidates", "network_change", "type", "ip", "port",
            "session_id", "new_path_id", "reason", "challenge_echo"]
    return {rng.choice(keys): random_json(rng, depth + 1) for _ in range(rng.randrange(6))}


def test_packet_parser_never_accepts_garbage():
    rng = random.Random(10)
    sender, receiver = channel_pair()
    valid = [sender.seal(kind, rng.randbytes(40)) for kind in sorted(t.TYPES)]
    for index in range(ITERATIONS):
        source = rng.choice(valid)
        data = mutate(rng, source) if index % 3 else rng.randbytes(rng.randrange(200))
        if data in valid:
            continue
        with pytest.raises(PacketError):
            receiver.open(data)
    assert receiver.window.highest == -1  # nothing was recorded
    for packet in valid:  # and the genuine ones still open
        receiver.open(packet)


def test_handshake_handler_never_accepts_mutations():
    rng = random.Random(11)
    alice, bob = Identity.generate(), Identity.generate()
    config = Config(handshake_rate=1e9, handshake_burst=10**9)
    initiator = Initiator(alice, bob.peer_id, [], config)
    responder = Responder(bob, config)
    msg2 = responder.handle_msg1(initiator.msg1, [])
    msg3, _ = Initiator.handle_msg2(initiator, msg2)
    initiator._done = False

    for _ in range(ITERATIONS):
        for original, handler in ((msg2, initiator.handle_msg2), (msg3, responder.handle_msg3)):
            data = mutate(rng, original)
            if data != original:
                with pytest.raises(HandshakeError):
                    handler(data)
        for data in (rng.randbytes(rng.randrange(120)), mutate(rng, initiator.msg1)):
            for handler in (initiator.handle_msg2, responder.handle_msg3):
                with pytest.raises(HandshakeError):
                    handler(data)
    assert responder.handle_msg3(msg3)  # pending state survived the abuse


def test_mutated_msg1_never_leads_to_a_session():
    rng = random.Random(12)
    alice, bob = Identity.generate(), Identity.generate()
    config = Config(handshake_rate=1e9, handshake_burst=10**9)
    answered = 0
    for _ in range(ITERATIONS):
        initiator = Initiator(alice, bob.peer_id, [], config)
        data = mutate(rng, initiator.msg1)
        if data == initiator.msg1:
            continue
        try:
            msg2 = Responder(bob, config).handle_msg1(data, [])
        except HandshakeError:
            continue
        answered += 1  # unauthenticated msg1 may be answered...
        with pytest.raises(HandshakeError):  # ...but the initiator must refuse
            initiator.handle_msg2(msg2)
    assert answered > 0


class NullTransport:
    kind = "direct"

    def sendto(self, data, addr):
        pass


def make_session(result):
    return Session(result, Config(), __import__("collections").Counter(), "x")


async def test_authenticated_but_malformed_payloads_do_not_crash():
    """A buggy or malicious *authenticated* peer must not crash us either."""
    rng = random.Random(13)
    a, b = run_handshake()
    sender, victim = make_session(a), make_session(b)
    transport = NullTransport()
    victim.paths.configure([transport], [])
    for _ in range(ITERATIONS):
        kind = rng.choice([k for k in t.TYPES if k != t.CLOSE])
        payload = (rng.randbytes(rng.randrange(40)) if rng.random() < 0.5
                   else json.dumps(random_json(rng)).encode())
        victim.on_datagram(transport, sender.channel.seal(kind, payload), ("127.0.0.1", 5))
        victim.paths.tick()
    assert victim.paths.active is None and not victim.paths.history


def test_peer_signal_and_datagram_entry_points():
    rng = random.Random(14)
    peer = Peer(Identity.generate(), ("127.0.0.1", 1))
    for _ in range(ITERATIONS):
        blob = rng.choice([b"H", b"S", b"?", b""]) + rng.randbytes(rng.randrange(100))
        peer._on_signal("someone", blob)
    assert peer.session is None


def test_candidate_parser():
    rng = random.Random(15)
    for _ in range(ITERATIONS):
        value = random_json(rng)
        try:
            for candidate in parse_candidates(value):
                assert 0 < candidate.port < 65536
        except ParseError:
            pass


def test_server_handlers_survive_garbage():
    from servers.relay_server import RelayServer

    class Sink:
        def sendto(self, data, addr):
            pass

    rng = random.Random(16)
    relay = RelayServer()
    relay._transport = Sink()
    for _ in range(ITERATIONS):
        kind = rng.choice([3, 4, 5, 9, 200])  # everything except ALLOCATE (async)
        relay.datagram_received(b"RL" + bytes([kind]) + rng.randbytes(rng.randrange(60)),
                                ("127.0.0.1", 1))
        relay.datagram_received(rng.randbytes(rng.randrange(30)), ("127.0.0.1", 1))
    assert not relay._allocations
