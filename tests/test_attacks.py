"""Attacks. Each test asserts the attack fails AND that the defence recorded it.

G1 mutual authentication   G2 confidentiality/integrity   G3 path switch authenticity
G4 replay resistance       G5 downgrade resistance        G6 infrastructure compromise
"""

import asyncio
import json
import logging

import pytest

from p2psf import transport as t
from p2psf.candidates import Candidate
from p2psf.errors import HandshakeError
from p2psf.identity import Identity
from p2psf.reliable import UNRELIABLE
from servers.evil import RelayEvil, SignalEvil, forged_packet
from servers.onpath_proxy import OnPathProxy

from conftest import active_type, block_direct, eventually, fast_config


class Attacker(asyncio.DatagramProtocol):
    """A socket the peers have never heard of."""

    def __init__(self):
        self.received: list[bytes] = []
        self.transport = None

    def datagram_received(self, data, addr):
        self.received.append(data)

    async def open(self):
        self.transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: self, local_addr=("127.0.0.1", 0))
        return self

    @property
    def addr(self):
        return self.transport.get_extra_info("sockname")[:2]


def tap(transport, kinds=None):
    """Record packets a transport sends (an on-path capture)."""
    captured = []

    def observe(data, addr):
        if kinds is None or data[1] in kinds:
            captured.append((data, addr))
        return True

    transport.send_filter = observe
    return captured


def drain_queue(queue):
    items = []
    while not queue.empty():
        items.append(queue.get_nowait())
    return items


def direct_addr(peer):
    return ("127.0.0.1", peer.direct.port)


async def settle():
    await asyncio.sleep(0.25)


# --- G4: replayed handshake messages ----------------------------------------

async def test_replayed_handshake_messages_rejected(world):
    evil = SignalEvil()  # no active flags: just records
    await world.start(signal_evil=evil)
    alice, bob, sa, sb = await world.pair()
    handshake = [(s, d, blob) for s, d, blob in evil.captured if blob[:1] == b"H"]
    msg1, msg2, msg3 = [next(h for h in handshake if h[2][1] == n) for n in (1, 2, 3)]
    import base64

    for sender, dest, blob in (msg1, msg2, msg3):
        world.signal._deliver(sender, dest, base64.b64encode(blob).decode())
    await settle()
    assert bob.counters["handshake_rejected_replayed_msg1"] == 1
    assert alice.counters["handshake_rejected_unexpected_message"] == 1
    assert bob.counters["handshake_rejected_unexpected_message"] == 1
    assert alice.session is sa and bob.session is sb  # nothing was reset


async def test_signaling_that_duplicates_everything_changes_nothing(world):
    await world.start(signal_evil=SignalEvil(replay=True))
    alice, bob, sa, sb = await world.pair()
    await settle()
    assert sa.sas == sb.sas
    assert bob.counters["handshake_rejected_replayed_msg1"] == 1
    assert bob.counters["handshake_rejected_unexpected_message"] == 1


# --- G4: replayed data -------------------------------------------------------

async def test_replayed_data_dropped_on_same_and_other_paths(world):
    await world.start()
    alice, bob, sa, sb = await world.pair()
    await eventually(lambda: any(p.type == "relay" and p.validated for p in sa.paths.paths.values()))
    captured = tap(alice.direct, {t.DATA})
    sa.send_datagram(b"pay 100 to mallory")
    assert await sb.recv(3) == b"pay 100 to mallory"
    packet, destination = captured[0]
    attacker = await Attacker().open()
    paths_before = len(sb.paths.paths)
    base = bob.counters["replay_dropped"]  # counters are shared by one peer

    alice.direct.sendto(packet, destination)              # same path
    attacker.transport.sendto(packet, direct_addr(bob))   # different source address
    relay_path = next(p for p in sa.paths.paths.values() if p.type == "relay")
    alice.relay.sendto(packet, relay_path.remote)         # different path (relay)
    await settle()

    assert bob.counters["replay_dropped"] >= base + 3
    assert sb.messages.empty()
    assert len(sb.paths.paths) == paths_before and not attacker.received


async def test_replayed_path_switch_rejected(world):
    await world.start()
    alice, bob = await world.peer(), await world.peer()
    captured = tap(alice.direct, {t.PATH_SWITCH})
    sa = await alice.connect(bob.identity.peer_id)
    sb = await bob.accept(3)
    await sa.wait_connected()
    await sb.wait_connected()
    packet, destination = captured[0]
    await eventually(lambda: any(p.type == "relay" and p.validated
                                 for p in sa.paths.paths.values()))
    switches = len(sb.paths.history)

    # 1. byte-for-byte replay: stopped by the packet window
    base = bob.counters["replay_dropped"]
    alice.direct.sendto(packet, destination)
    await settle()
    assert bob.counters["replay_dropped"] == base + 1

    # 2. same switch_seq in a fresh packet: stopped by switch_seq
    path = sa.paths.active
    message = {"session_id": sa.channel.session_id.hex(), "new_path_id": path.path_id,
               "reason": "replayed", "switch_seq": sb.paths.last_peer_switch_seq,
               "challenge_echo": path.peer_challenge.hex()}
    sa.paths.send(path, t.PATH_SWITCH, json.dumps(message).encode())
    await settle()
    assert bob.counters["switch_replay_rejected"] == 1

    # 3. a switch built for one path, delivered on another: not bound to it
    other = next(p for p in sa.paths.paths.values() if p.type == "relay" and p.validated)
    message.update(switch_seq=10_000, new_path_id=other.path_id)  # echo is still the direct one
    sa.paths.send(other, t.PATH_SWITCH, json.dumps(message).encode())
    await settle()
    assert bob.counters["switch_wrong_path"] == 1
    assert len(sb.paths.history) == switches and active_type(sb) == "host"


async def test_forged_switch_and_candidates_update_rejected(world):
    await world.start()
    alice, bob = await world.peer(), await world.peer()
    captured = tap(alice.direct, {t.PROBE})
    sa = await alice.connect(bob.identity.peer_id)
    sb = await bob.accept(3)
    await sa.wait_connected()
    await sb.wait_connected()
    template = captured[-1][0]
    attacker = await Attacker().open()
    active, history = sb.paths.active, len(sb.paths.history)
    remote = list(sb.paths.remote_candidates)

    for ptype in (t.PATH_SWITCH, t.CANDIDATES_UPDATE):
        forged = bytearray(forged_packet(template, ptype))
        attacker.transport.sendto(bytes(forged), direct_addr(bob))
        alice.direct.sendto(forged_packet(template, ptype), direct_addr(bob))  # spoofed source
        world.signal._deliver("alice", bob.identity.peer_id,
                              __import__("base64").b64encode(b"S" + bytes(forged)).decode())
    await settle()

    assert bob.counters["auth_failure"] + bob.counters["replay_dropped"] >= 6
    assert bob.counters["auth_failure"] >= 4
    assert sb.paths.active is active and len(sb.paths.history) == history
    assert sb.paths.remote_candidates == remote and not attacker.received


async def test_replayed_candidates_update_rejected(world):
    await world.start()
    alice, bob, sa, sb = await world.pair()
    payload = sa.paths.encode_candidates_update(alice.candidates, False)
    path = sa.paths.active
    sa.paths.send(path, t.CANDIDATES_UPDATE, payload)
    sa.paths.send(path, t.CANDIDATES_UPDATE, payload)  # same seq, fresh packet number
    await settle()
    assert bob.counters["candidates_updates"] == 1
    assert bob.counters["candidates_replay_rejected"] == 1


# --- G5: downgrade -----------------------------------------------------------

@pytest.mark.parametrize("attack", ["tamper_candidates", "downgrade_version"])
async def test_signaling_tampering_aborts_handshake(world, attack):
    await world.start(signal_evil=SignalEvil(**{attack: True}))
    config = fast_config(versions=(1, 2))
    alice, bob = await world.peer(config), await world.peer(config)
    with pytest.raises(HandshakeError) as err:
        await alice.connect(bob.identity.peer_id)
    assert err.value.reason in ("transcript_mismatch", "downgrade_detected")
    assert alice.counters[f"handshake_rejected_{err.value.reason}"] == 1
    assert world.signal.evil.attacks >= 1
    assert alice.session is None and bob.session is None


# --- G1: impersonation -------------------------------------------------------

async def test_signaling_mitm_cannot_impersonate(world):
    await world.start(signal_evil=SignalEvil(mitm_keys=True))
    alice, bob = await world.peer(), await world.peer()
    with pytest.raises(HandshakeError) as err:
        await alice.connect(bob.identity.peer_id)
    assert err.value.reason == "identity_mismatch"
    assert alice.counters["handshake_rejected_identity_mismatch"] == 1
    assert alice.session is None and bob.session is None


async def test_listener_expecting_a_peer_rejects_others(world):
    await world.start()
    friend = await world.peer()
    bob = await world.peer(expect=friend.identity.peer_id)
    stranger = await world.peer()
    await stranger.connect(bob.identity.peer_id)  # authenticates bob, not accepted by bob
    await eventually(lambda: bob.counters["handshake_rejected_identity_mismatch"] == 1)
    assert bob.session is None


# --- G2/G6: the relay -------------------------------------------------------

async def relay_only_pair(world, evil=None):
    await world.start(relay_evil=evil)
    return await world.pair(fast_config(allow_direct=False))


async def exchange_reliably(sa, sb, count=40):
    for index in range(count):
        sa.send(b"secret-plaintext a%d" % index)
        sb.send(b"secret-plaintext b%d" % index)
    for index in range(count):
        assert await sb.recv(15) == b"secret-plaintext a%d" % index
        assert await sa.recv(15) == b"secret-plaintext b%d" % index


async def test_relay_sees_only_ciphertext(world):
    await world.start()
    seen: list[bytes] = []
    world.relay.taps.append(seen.append)
    alice, bob, sa, sb = await world.pair(fast_config(allow_direct=False))
    await exchange_reliably(sa, sb)
    assert len(seen) > 40
    assert not any(b"secret-plaintext" in packet for packet in seen)


async def test_relay_bit_flips_dropped_and_session_survives(world):
    alice, bob, sa, sb = await relay_only_pair(world, RelayEvil(flip_bits=0.25, seed=1))
    await exchange_reliably(sa, sb)
    failures = alice.counters["auth_failure"] + bob.counters["auth_failure"]
    assert world.relay.evil.attacks > 0 and failures > 0
    assert active_type(sa) == "relay"


async def test_hostile_relay_replay_inject_redirect(world):
    evil = RelayEvil(replay=True, inject_switch=True, redirect=True, seed=2)
    alice, bob, sa, sb = await relay_only_pair(world, evil)
    await exchange_reliably(sa, sb)
    await asyncio.sleep(1.0)
    assert sa.messages.empty() and sb.messages.empty()  # exactly once
    total = alice.counters + bob.counters
    assert total["replay_dropped"] > 0 and total["auth_failure"] > 0
    assert total["new_address_seen"] > 0  # spoofed sources were noticed...
    for session in (sa, sb):
        assert session.paths.active.remote[0] == "127.0.0.1"  # ...but never switched to
        assert all(h["to"].startswith("relay:127.0.0.1") for h in session.paths.history)


# --- G3: spoofed addresses and anti-amplification ---------------------------

async def test_spoofed_source_does_not_migrate_and_amplification_is_bounded(world):
    await world.start()
    alice, bob, sa, sb = await world.pair()
    attacker = await Attacker().open()
    stolen: list[bytes] = []

    def steal(data, addr):  # on-path attacker diverts one genuine data packet
        if data[1] == t.DATA and not stolen:
            stolen.append(data)
            return False
        return True

    alice.direct.send_filter = steal
    active = sb.paths.active
    sa.send_datagram(b"hello")
    attacker.transport.sendto(stolen[0], direct_addr(bob))
    assert await sb.recv(3) == b"hello"  # authentic data is still accepted
    await asyncio.sleep(1.5)

    assert bob.counters["new_address_seen"] == 1
    assert attacker.received, "bob should have tried to validate the new address"
    assert sum(map(len, attacker.received)) <= 3 * len(stolen[0])
    assert bob.counters["amplification_limited"] > 0
    assert all(p[1] == t.PROBE for p in attacker.received)  # never any data
    assert sb.paths.active is active


async def test_unauthenticated_packets_never_cause_anything(world):
    await world.start()
    alice, bob, sa, sb = await world.pair()
    attacker = await Attacker().open()
    paths, history = len(sb.paths.paths), len(sb.paths.history)
    for junk in (b"direct path failed", b"\x01" * 80, bytes(200)):
        attacker.transport.sendto(junk, direct_addr(bob))
    await settle()
    assert len(sb.paths.paths) == paths and len(sb.paths.history) == history
    assert not attacker.received and active_type(sb) == "host"


# --- G6: lying reflector and forced relay ------------------------------------

async def test_lying_reflector_at_worst_forces_relay(world):
    await world.start(signal_evil=SignalEvil(lie_reflexive=True))
    # Behind "NAT": no usable host candidates, only the (false) reflexive one.
    config = fast_config(host_candidates=False)
    alice, bob, sa, sb = await world.pair(config)
    assert world.signal.evil.attacks >= 2
    assert any(c.ip == "192.0.2.66" for c in sb.paths.remote_candidates)
    assert active_type(sa) == active_type(sb) == "relay"
    assert sa.sas == sb.sas
    await exchange_reliably(sa, sb, 10)


async def test_forced_relay_keeps_every_security_property(world, caplog):
    caplog.set_level(logging.INFO, logger="p2psf")
    await world.start()
    alice, bob, sa, sb = await world.pair()
    block_direct(alice, bob)  # the attacker drops the direct path
    await eventually(lambda: active_type(sa) == "relay" == active_type(sb))
    assert "PATH SWITCH" in caplog.text and "keepalives unanswered" in caplog.text

    seen: list[bytes] = []
    world.relay.taps.append(seen.append)
    await exchange_reliably(sa, sb, 10)
    assert seen and not any(b"secret-plaintext" in p for p in seen)

    relay_path = sa.paths.active
    captured = tap_relay(alice)
    sa.send_datagram(b"once")
    assert await sb.recv(3) == b"once"
    base_replay, base_auth = bob.counters["replay_dropped"], bob.counters["auth_failure"]
    packet = captured[-1]
    alice.relay.sendto(packet, relay_path.remote)
    alice.relay.sendto(forged_packet(packet, t.PATH_SWITCH), relay_path.remote)
    await settle()
    assert bob.counters["replay_dropped"] > base_replay
    assert bob.counters["auth_failure"] > base_auth
    assert sb.messages.empty() and active_type(sb) == "relay"


def tap_relay(peer):
    captured: list[bytes] = []
    original = peer.relay.sendto

    def observe(data, addr):
        if data[1] == t.DATA:
            captured.append(data)
        original(data, addr)

    peer.relay.sendto = observe
    return captured


# --- on-path proxy -----------------------------------------------------------

async def test_on_path_proxy_attacks_then_drop_and_recovery(world):
    await world.start()
    proxy = OnPathProxy(("127.0.0.1", 9), seed=3)
    await proxy.start()
    world.extra.append(proxy)
    bob = await world.peer(advertise=[proxy.addr])  # all direct traffic crosses the proxy
    proxy.target = direct_addr(bob)
    alice = await world.peer(advertise=[])
    sa = await alice.connect(bob.identity.peer_id)
    sb = await bob.accept(3)
    await sa.wait_connected()
    await sb.wait_connected()
    assert sa.paths.active.remote == proxy.addr

    proxy.flip_bits, proxy.replay = 0.15, True
    proxy.inject_switch, proxy.redirect = True, True
    for index in range(80):
        sa.send(b"through the attacker %d" % index)
    for index in range(80):
        assert await sb.recv(15) == b"through the attacker %d" % index
    assert proxy.attacks > 0
    assert bob.counters["auth_failure"] > 0 and bob.counters["replay_dropped"] > 0
    assert all(str(proxy.sink.transport.get_extra_info("sockname")[1]) not in h["to"]
               for h in sb.paths.history)

    proxy.flip_bits, proxy.replay = 0.0, False
    proxy.inject_switch, proxy.redirect = False, False
    proxy.drop = True
    await eventually(lambda: active_type(sa) == "relay" == active_type(sb))
    proxy.drop = False
    await eventually(lambda: sa.paths.active is not None and sa.paths.active.type != "relay"
                     and sb.paths.active is not None and sb.paths.active.type != "relay")


# --- relay permissions and quotas -------------------------------------------

async def test_relay_forwards_only_permitted_addresses_and_enforces_quota(world):
    await world.start()
    alice = await world.peer()
    attacker = await Attacker().open()
    allocation = next(iter(world.relay._allocations.values()))
    base = alice.counters["no_session"]
    attacker.transport.sendto(b"unsolicited" * 10, alice.relay.relayed_addr)
    await settle()
    assert world.relay.stats["unpermitted_dropped"] == 1
    assert alice.counters["no_session"] == base

    alice.relay.permit(attacker.addr)
    await settle()
    world.relay.max_bytes = allocation.bytes_used + 150
    for _ in range(5):
        attacker.transport.sendto(b"x" * 100, alice.relay.relayed_addr)
    await settle()
    assert world.relay.stats["quota_dropped"] == 4


async def test_relay_allocation_expires_without_refresh(world):
    await world.start()
    world.relay.lifetime = 0.3
    world.relay._task.cancel()
    world.relay._task = asyncio.create_task(world.relay._expire_loop())
    await world.peer()
    assert len(world.relay._allocations) == 1
    await eventually(lambda: not world.relay._allocations)


async def test_candidate_update_flood_cannot_aim_probes_at_victims(world):
    """Even the authenticated peer cannot turn us into a traffic cannon."""
    await world.start()
    alice, bob, sa, sb = await world.pair()
    path = sa.paths.active
    for round_ in range(20):
        victims = [Candidate("host", f"192.0.2.{i + 1}", 1000 + round_) for i in range(16)]
        sa.paths.send(path, t.CANDIDATES_UPDATE,
                      sa.paths.encode_candidates_update(victims, False))
    await settle()
    assert bob.counters["candidates_updates"] <= 6
    assert bob.counters["candidates_rate_limited"] >= 14
    assert len(sb.paths.paths) <= sb.config.max_paths


async def test_relay_does_not_amplify(world):
    await world.start()
    attacker = await Attacker().open()
    for size in (3, 19, 39, 40, 200):
        attacker.transport.sendto(b"RL\x03".ljust(size, b"\0"), world.relay.addr)
    await settle()
    assert len(attacker.received) == 2
    assert all(len(reply) <= 40 for reply in attacker.received)


async def test_relay_allowlist(world):
    await world.start()
    friend = Identity.generate()
    world.relay.allow = {friend.peer_id}
    assert (await world.peer(identity=friend)).relay is not None
    assert (await world.peer()).relay is None
    assert world.relay.stats["bad_requests"] >= 1
