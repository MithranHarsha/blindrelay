#!/usr/bin/env python3
"""Self-contained local demo: both peers and all servers over real UDP/TCP sockets.

    python scripts/demo.py
"""

import asyncio
import logging
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

from p2psf import transport as t                    # noqa: E402
from p2psf.cli import format_status                 # noqa: E402
from p2psf.config import Config                     # noqa: E402
from p2psf.errors import HandshakeError             # noqa: E402
from p2psf.identity import Identity                 # noqa: E402
from p2psf.peer import Peer                         # noqa: E402
from servers.evil import SignalEvil, forged_packet  # noqa: E402
from servers.relay_server import RelayServer        # noqa: E402
from servers.signal_server import SignalServer      # noqa: E402


def step(title: str) -> None:
    print(f"\n=== {title} ===", flush=True)


async def until(predicate, timeout: float = 15.0) -> None:
    async with asyncio.timeout(timeout):
        while not predicate():
            await asyncio.sleep(0.02)


def active(session) -> str | None:
    return session.paths.active.type if session.paths.active else None


def demo_config(**extra) -> Config:
    return Config(keepalive_interval=0.3, probe_timeout=0.4, upgrade_interval=2.0,
                  direct_timeout=2.0, fresh_window=2.0,
                  probe_schedule=(0.0, 0.1, 0.3, 0.7, 1.2), **extra)


async def make_peer(signal, relay, config=None) -> Peer:
    peer = Peer(Identity.generate(), signal.addr, relay.addr, config or demo_config(),
                bind_host="127.0.0.1")
    await peer.start()
    return peer


async def chat(sender, receiver, text: str) -> None:
    sender.send(text.encode())
    print(f"    delivered: {(await receiver.recv(10)).decode()!r}")


async def main() -> None:
    signal, relay = SignalServer(), RelayServer()
    await signal.start()
    await relay.start()
    seen_by_relay: list[bytes] = []
    relay.taps.append(seen_by_relay.append)
    alice, bob = await make_peer(signal, relay), await make_peer(signal, relay)

    step("1. Authenticated handshake over signaling, then a direct path")
    sa = await alice.connect(bob.identity.peer_id)
    sb = await bob.accept(5)
    await sa.wait_connected()
    await sb.wait_connected()
    print(f"    SAS  alice: {sa.sas}   bob: {sb.sas}")
    await chat(sa, sb, "hello over the direct path")

    step("2. A firewall drops direct traffic: authenticated fallback to the relay")
    alice.direct.blocked = bob.direct.blocked = True
    sa.send(b"sent while the direct path was dead")
    await until(lambda: active(sa) == "relay" == active(sb))
    print(f"    delivered: {(await sb.recv(10)).decode()!r}")
    await chat(sb, sa, "hello over the relay")
    leaked = any(b"hello over" in packet for packet in seen_by_relay)
    print(f"    relay forwarded {len(seen_by_relay)} packets; plaintext visible: {leaked}")

    step("3. The firewall rule is removed: upgrade back to direct")
    alice.direct.blocked = bob.direct.blocked = False
    await until(lambda: active(sa) == "host" == active(sb))
    await chat(sa, sb, "direct again")

    step("4. Attack: replay a captured data packet")
    captured: list = []
    alice.direct.send_filter = lambda data, addr: captured.append((data, addr)) or True
    await chat(sa, sb, "pay mallory 100")
    alice.direct.send_filter = None
    packet, address = next(c for c in captured if c[0][1] == t.DATA)
    before = bob.counters["replay_dropped"]
    alice.direct.sendto(packet, address)
    await asyncio.sleep(0.2)
    print(f"    replay_dropped: {before} -> {bob.counters['replay_dropped']}; "
          f"delivered again: {not sb.messages.empty()}")

    step("5. Attack: inject a forged PATH_SWITCH")
    before = bob.counters["auth_failure"]
    alice.direct.sendto(forged_packet(packet, t.PATH_SWITCH), address)
    await asyncio.sleep(0.2)
    print(f"    auth_failure: {before} -> {bob.counters['auth_failure']}; "
          f"bob still on: {active(sb)}")

    step("6. Network change: bob gets new sockets, same session")
    session_id = sa.channel.session_id
    await bob.rebind()
    await until(lambda: active(sa) == "host" == active(sb)
                and sa.paths.active.remote[1] == bob.direct.port)
    await chat(sa, sb, "still the same session after roaming")
    print(f"    session id unchanged: {sa.channel.session_id == session_id}")

    step("7. status (alice)")
    print(format_status(sa.status()))

    for flag, title in (("downgrade_version", "downgrade the offered cipher suites"),
                        ("tamper_candidates", "strip direct candidates"),
                        ("mitm_keys", "substitute its own keys (impersonation)")):
        step(f"8. Attack: a malicious signaling server tries to {title}")
        evil_signal = SignalServer(evil=SignalEvil(**{flag: True}))
        await evil_signal.start()
        victim, target = (await make_peer(evil_signal, relay),
                          await make_peer(evil_signal, relay))
        try:
            await victim.connect(target.identity.peer_id)
            raise SystemExit("ATTACK SUCCEEDED - this is a bug")
        except HandshakeError as exc:
            print(f"    handshake aborted: {exc.reason}")
        await victim.close()
        await target.close()
        await evil_signal.stop()

    await alice.close()
    await bob.close()
    await signal.stop()
    await relay.stop()
    step("demo complete")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="  [%(name)s] %(message)s",
                        stream=sys.stdout)
    asyncio.run(main())
