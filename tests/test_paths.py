"""Milestones 4-7: signaling, probing, relay fallback, upgrade, migration, rekey."""

import asyncio

from conftest import active_type, block_direct, eventually, fast_config


async def exchange(session_a, session_b, count=20, tag=b"m"):
    for index in range(count):
        session_a.send(tag + b" a->b %d" % index)
        session_b.send(tag + b" b->a %d" % index)
    for index in range(count):
        assert await session_b.recv(8) == tag + b" a->b %d" % index
        assert await session_a.recv(8) == tag + b" b->a %d" % index


async def test_direct_path_on_localhost(world):
    await world.start()
    alice, bob, sa, sb = await world.pair()
    assert sa.sas == sb.sas
    assert active_type(sa) == active_type(sb) == "host"
    await exchange(sa, sb)
    assert sa.status()["switches"][0]["reason"] == "initial path"


async def test_relay_fallback_when_direct_blocked_from_the_start(world):
    await world.start()
    alice, bob = await world.peer(), await world.peer()
    block_direct(alice, bob)
    sa = await alice.connect(bob.identity.peer_id)
    sb = await bob.accept(3)
    await sa.wait_connected()
    await sb.wait_connected()
    assert active_type(sa) == active_type(sb) == "relay"
    assert "relay fallback" in sa.paths.history[-1]["reason"]
    await exchange(sa, sb)


async def test_fallback_mid_session_then_upgrade(world):
    await world.start()
    alice, bob, sa, sb = await world.pair()
    await exchange(sa, sb, 5)

    block_direct(alice, bob)
    for index in range(20):  # sent into the dead path; must still arrive
        sa.send(b"during outage %d" % index)
    await eventually(lambda: active_type(sa) == "relay" == active_type(sb))
    for index in range(20):
        assert await sb.recv(8) == b"during outage %d" % index
    assert "unanswered" in sa.paths.history[-1]["reason"]

    block_direct(alice, bob, blocked=False)
    await eventually(lambda: active_type(sa) == "host" == active_type(sb))
    assert "upgrade" in sa.paths.history[-1]["reason"]
    await exchange(sa, sb, 5, b"after")


async def test_relay_only_capability(world):
    await world.start()
    alice, bob, sa, sb = await world.pair(fast_config(), fast_config(allow_direct=False))
    assert active_type(sa) == active_type(sb) == "relay"
    assert all(p.type == "relay" for p in sa.paths.paths.values())


async def _migrate(world, who):
    await world.start()
    alice, bob, sa, sb = await world.pair()
    peer = alice if who == "alice" else bob
    session_id = sa.channel.session_id
    old_port = peer.direct.port
    received = []

    async def stream():
        for index in range(100):
            sa.send(b"a%d" % index)
            sb.send(b"b%d" % index)
            await asyncio.sleep(0.01)

    sender = asyncio.create_task(stream())
    await asyncio.sleep(0.2)
    await peer.rebind()
    await sender
    for index in range(100):
        assert await sb.recv(10) == b"a%d" % index
        assert await sa.recv(10) == b"b%d" % index
    await eventually(lambda: active_type(sa) == "host" == active_type(sb))
    assert peer.direct.port != old_port
    assert sa.channel.session_id == session_id and alice.session is sa and bob.session is sb
    assert any("network change" in h["reason"] for h in sa.paths.history), sa.paths.history
    moved, other = (sa, sb) if who == "alice" else (sb, sa)
    assert other.paths.active.remote[1] == peer.direct.port


async def test_controlling_peer_migrates_without_data_loss(world):
    await _migrate(world, "alice")


async def test_controlled_peer_migrates_without_data_loss(world):
    await _migrate(world, "bob")


async def test_rekey_mid_session(world):
    await world.start()
    alice, bob, sa, sb = await world.pair(fast_config(rekey_packets=25))
    await exchange(sa, sb, 150)
    assert sa.channel.send_epoch >= 2 and sb.channel.recv_epoch >= 2
    assert sb.channel.send_epoch >= 2 and sa.channel.recv_epoch >= 2


async def test_reconnect_pins_and_detects_changed_key(world, tmp_path):
    import pytest

    from p2psf.errors import PinMismatchError
    from p2psf.identity import KnownPeers

    await world.start()
    store = tmp_path / "known.json"
    alice = await world.peer(known_peers=KnownPeers(store))
    bob = await world.peer()
    await alice.connect(bob.identity.peer_id, alias="bob")
    assert alice.known.get("bob")["peer_id"] == bob.identity.peer_id
    await alice.connect(alias="bob")

    impostor = await world.peer()
    with pytest.raises(PinMismatchError):
        await alice.connect(impostor.identity.peer_id, alias="bob")
    assert alice.counters["handshake_rejected_pin_mismatch"] == 1
    assert impostor.session is None  # msg3 was never sent


async def test_offline_message_queue(world):
    await world.start()
    from p2psf.identity import Identity

    alice = await world.peer()
    bob_identity = Identity.generate()
    task = asyncio.create_task(alice.connect(bob_identity.peer_id))
    await asyncio.sleep(0.2)
    bob = await world.peer(identity=bob_identity)  # registers after msg1 was sent
    session = await task
    await session.wait_connected()
    assert (await bob.accept(3)).sas == session.sas


async def test_one_way_loss_does_not_strand_the_controlled_side(world):
    from p2psf import transport as t

    await world.start()
    alice, bob, sa, sb = await world.pair()
    # Only the answers to bob's keepalives are lost.
    alice.direct.send_filter = lambda data, addr: data[1] != t.PROBE_ACK
    await eventually(lambda: bob.counters["active_path_unanswered"] >= 2)
    assert active_type(sa) == active_type(sb) == "host"
    sb.send(b"bob can still talk")
    assert await sa.recv(3) == b"bob can still talk"


async def test_local_address_change_is_detected(world, monkeypatch):
    from p2psf.identity import Identity
    from p2psf.peer import Peer

    await world.start()
    addresses = ["10.0.0.1"]
    monkeypatch.setattr(Peer, "_local_addresses", lambda self, ip: list(addresses))
    peer = Peer(Identity.generate(), world.signal.addr, world.relay.addr,
                fast_config(watch_interval=0.05))
    await peer.start()
    world.peers.append(peer)
    port = peer.direct.port
    await asyncio.sleep(0.2)
    assert peer.direct.port == port
    addresses[:] = ["192.168.9.9"]
    await eventually(lambda: peer.direct.port != port)


async def test_status_reports_zero_rtt(world):
    await world.start()
    _, _, sa, _ = await world.pair()
    sa.paths.active.rtt = 0.0
    status = sa.status()
    assert status["rtt_ms"] == 0.0
    assert any(p["rtt_ms"] == 0.0 for p in status["paths"])


async def test_peer_start_closes_transports_on_signal_failure():
    import pytest

    from p2psf.identity import Identity
    from p2psf.peer import Peer

    with __import__("socket").socket() as sock:
        sock.bind(("127.0.0.1", 0))
        unused_port = sock.getsockname()[1]

    peer = Peer(Identity.generate(), ("127.0.0.1", unused_port), None,
                fast_config(allow_direct=False), bind_host="127.0.0.1")
    with pytest.raises(OSError):
        await peer.start()
    assert peer.direct is not None and peer.direct.closed


def test_peer_rejects_unpinned_expect_alias(tmp_path):
    import pytest

    from p2psf.errors import P2PError
    from p2psf.identity import Identity, KnownPeers
    from p2psf.peer import Peer

    with pytest.raises(P2PError, match="unknown alias"):
        Peer(Identity.generate(), ("127.0.0.1", 7400),
             known_peers=KnownPeers(tmp_path / "known.json"), expect="bob")
