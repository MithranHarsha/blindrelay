"""Command line client: identity management, encrypted chat and file transfer.

    p2psf-peer id
    p2psf-peer listen  --signal HOST:PORT [--relay HOST:PORT]
    p2psf-peer connect PEER_ID_OR_ALIAS --signal HOST:PORT [--relay HOST:PORT]
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
import time
from pathlib import Path

from .config import Config
from .errors import HandshakeError, P2PError, PinMismatchError
from .identity import PEER_ID_LEN, Identity, KnownPeers
from .peer import Peer, Session
from .reliable import MAX_MESSAGE

TEXT, FILE_START, FILE_CHUNK, FILE_END = b"T", b"F", b"C", b"E"
CHUNK = MAX_MESSAGE - 1
MAX_FILE = 100 * 1024 * 1024

HELP = """commands:
  /status           active path, RTT, counters, switch history
  /send PATH        send a file
  /sas              show the short authentication string
  /verified         record that you compared the SAS with your peer
  /block-direct     simulate a firewall dropping direct traffic
  /unblock-direct   lift it
  /rebind           simulate a network change (new sockets)
  /rekey            rotate the sending key now
  /quit             leave
anything else is sent as a chat message"""


def out(text: str) -> None:
    print(text, flush=True)


def clean(text: str) -> str:
    """Strip control characters so a peer cannot drive our terminal."""
    return "".join(c if c.isprintable() or c == "\t" else "?" for c in text)


def format_status(status: dict) -> str:
    lines = [
        f"peer        {status['peer_id']}  ({status['role']} side, SAS {status['sas']})",
        f"active path {status['active_path']}  type={status['active_type']}  "
        f"rtt={status['rtt_ms']} ms",
        f"packets     sent={status['packets_sent']} received={status['packets_received']}",
        f"dropped     replays={status['replays_dropped']} "
        f"auth_failures={status['auth_failures']}",
        f"key epoch   send={status['key_epoch']['send']} recv={status['key_epoch']['recv']}   "
        f"unacked={status['unacked_messages']}",
        "paths:",
    ]
    lines += [f"  {p['state']:<9} {p['path']}  rtt={p['rtt_ms']}" for p in status["paths"]]
    lines.append("switch history:")
    lines += [
        f"  {time.strftime('%H:%M:%S', time.localtime(s['time']))} #{s['seq']} "
        f"{s['from'] or 'none'} -> {s['to']}  [{s['decided_by']}] {s['reason']}"
        for s in status["switches"]
    ]
    return "\n".join(lines)


class FileReceiver:
    def __init__(self, directory: Path):
        self.directory = directory
        self.handle = None
        self.remaining = 0
        self.path: Path | None = None

    def start(self, header: bytes) -> None:
        info = json.loads(header)
        name = clean(os.path.basename(str(info["name"]))).lstrip(".")[:120] or "file"
        size = int(info["size"])
        if not 0 <= size <= MAX_FILE:
            raise ValueError("unreasonable file size")
        self.directory.mkdir(parents=True, exist_ok=True)
        path, index = self.directory / name, 1
        while path.exists():
            path, index = self.directory / f"{index}-{name}", index + 1
        self.close()
        self.handle, self.remaining, self.path = open(path, "xb"), size, path
        out(f"* receiving {path.name} ({size} bytes)")

    def chunk(self, data: bytes) -> None:
        if self.handle and len(data) <= self.remaining:
            self.handle.write(data)
            self.remaining -= len(data)

    def end(self) -> None:
        if self.handle:
            complete = self.remaining == 0
            self.close()
            out(f"* file {'saved to' if complete else 'INCOMPLETE at'} {self.path}")

    def close(self) -> None:
        if self.handle:
            self.handle.close()
            self.handle = None


async def send_file(session: Session, path: Path) -> None:
    data = path.read_bytes()
    if len(data) > MAX_FILE:
        out("! file too large")
        return
    session.send(FILE_START + json.dumps({"name": path.name[:200], "size": len(data)}).encode())
    for offset in range(0, len(data), CHUNK):
        session.send(FILE_CHUNK + data[offset:offset + CHUNK])
        while session.reliable.unacked > 256:
            await asyncio.sleep(0.01)
    session.send(FILE_END)
    await session.drain(600)
    out(f"* sent {path.name} ({len(data)} bytes)")


async def receive_loop(session: Session, downloads: Path) -> None:
    files = FileReceiver(downloads)
    try:
        while True:
            message = await session.recv()
            kind, body = message[:1], message[1:]
            try:
                if kind == TEXT:
                    out(f"<peer> {clean(body.decode(errors='replace'))}")
                elif kind == FILE_START:
                    files.start(body)
                elif kind == FILE_CHUNK:
                    files.chunk(body)
                elif kind == FILE_END:
                    files.end()
            except (ValueError, KeyError, TypeError, OSError) as exc:
                out(f"! bad message from peer: {exc}")
    finally:
        files.close()


async def stdin_lines():
    """Lines from stdin without blocking the event loop (terminal or pipe)."""
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue = asyncio.Queue()
    import threading

    def read() -> None:
        for line in sys.stdin:
            loop.call_soon_threadsafe(queue.put_nowait, line.rstrip("\n"))
        loop.call_soon_threadsafe(queue.put_nowait, None)

    threading.Thread(target=read, daemon=True).start()
    while (line := await queue.get()) is not None:
        yield line


class Chat:
    def __init__(self, peer: Peer, args):
        self.peer = peer
        self.args = args
        self.receiver: asyncio.Task | None = None
        self.tasks: set = set()

    @property
    def session(self) -> Session | None:
        return self.peer.session

    def attach(self, session: Session) -> None:
        if self.receiver:
            self.receiver.cancel()
        self.receiver = asyncio.create_task(receive_loop(session, Path(self.args.downloads)))
        entry = self.peer.known.get(session.alias) or {}
        out(f"* secure session with {session.peer_id}")
        out(f"* SAS: {session.sas}   "
            + ("(previously verified key)" if entry.get("verified") else
               "compare this with your peer over another channel, then type /verified"))

    async def command(self, line: str) -> bool:
        """Handle one input line; False means quit."""
        name, _, argument = line.partition(" ")
        session = self.session
        if name == "/quit":
            return False
        if name == "/help":
            out(HELP)
        elif name == "/block-direct":
            self.peer.direct.blocked = True
            out("* direct traffic is now dropped (simulated firewall)")
        elif name == "/unblock-direct":
            self.peer.direct.blocked = False
            out("* direct traffic restored")
        elif session is None:
            out("! no session yet")
        elif session.closed.is_set():
            out("! the peer closed the session")
        elif name == "/status":
            out(format_status(session.status()))
        elif name == "/sas":
            out(f"* SAS: {session.sas}")
        elif name == "/verified":
            self.peer.known.mark_verified(session.alias)
            out(f"* marked '{session.alias}' as verified")
        elif name == "/rebind":
            blocked = self.peer.direct.blocked
            await self.peer.rebind()
            self.peer.direct.blocked = blocked
            out(f"* rebound; direct port is now {self.peer.direct.port}")
        elif name == "/rekey":
            if not session.rekey():
                out("! no active path right now; try again in a moment")
        elif name == "/send":
            path = Path(argument.strip()).expanduser()
            if not path.is_file():
                out("! no such file")
            else:
                task = asyncio.create_task(send_file(session, path))
                self.tasks.add(task)
                task.add_done_callback(self.tasks.discard)
        elif name.startswith("/"):
            out("! unknown command; try /help")
        elif line:
            data = line.encode()
            for offset in range(0, len(data), CHUNK):
                session.send(TEXT + data[offset:offset + CHUNK])
        return True

    async def run(self) -> None:
        watcher = None
        if self.args.command == "listen":
            async def watch() -> None:
                while True:
                    self.attach(await self.peer.accept())
            watcher = asyncio.create_task(watch())
        async for line in stdin_lines():
            if not await self.command(line):
                break
        if self.session and not self.session.closed.is_set():
            try:
                await self.session.drain(3)
            except TimeoutError:
                out("! some messages were not delivered")
        for task in (watcher, self.receiver, *self.tasks):
            if task:
                task.cancel()


def parse_addr(text: str) -> tuple[str, int]:
    host, sep, port = text.rpartition(":")
    if not sep or not host or not port.isdigit():
        raise argparse.ArgumentTypeError("expected HOST:PORT")
    return host, int(port)


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--home", default=os.environ.get("P2PSF_HOME", "~/.p2psf"),
                        help="directory for identity.key and known_peers.json")
    common.add_argument("-v", "--verbose", action="store_true")
    network = argparse.ArgumentParser(add_help=False, parents=[common])
    network.add_argument("--signal", type=parse_addr, required=True, help="HOST:PORT")
    network.add_argument("--relay", type=parse_addr, help="HOST:PORT")
    network.add_argument("--bind", default="0.0.0.0")
    network.add_argument("--port", type=int, default=0, help="local UDP port")
    network.add_argument("--advertise", type=parse_addr, action="append",
                         help="use this as the direct candidate instead of discovering one")
    network.add_argument("--no-direct", action="store_true", help="relay only")
    network.add_argument("--no-host-candidates", action="store_true")
    network.add_argument("--upgrade-interval", type=float, default=20.0,
                         help="seconds between direct re-probes while on the relay")
    network.add_argument("--downloads", default="downloads")

    parser = argparse.ArgumentParser(prog="p2psf-peer", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("id", parents=[common], help="show (creating if needed) your peer ID")
    listen = sub.add_parser("listen", parents=[network], help="wait for a peer")
    listen.add_argument("--expect", help="accept only this alias or peer ID")
    connect = sub.add_parser("connect", parents=[network], help="connect to a peer")
    connect.add_argument("target", help="26-character peer ID, or a pinned alias")
    connect.add_argument("--alias", help="nickname to pin this peer's key under")
    return parser


async def run(args) -> int:
    home = Path(args.home).expanduser()
    identity = Identity.load_or_create(home / "identity.key")
    if args.command == "id":
        out(identity.peer_id)
        return 0
    config = Config(allow_direct=not args.no_direct,
                    host_candidates=not args.no_host_candidates,
                    upgrade_interval=args.upgrade_interval)
    peer = Peer(identity, args.signal, args.relay, config,
                KnownPeers(home / "known_peers.json"), bind_host=args.bind,
                advertise=args.advertise, expect=getattr(args, "expect", None),
                port=args.port)
    await peer.start()
    try:
        out(f"* my peer ID: {identity.peer_id}")
        chat = Chat(peer, args)
        if args.command == "connect":
            is_id = len(args.target) == PEER_ID_LEN and not peer.known.get(args.target)
            alias = args.alias or (None if is_id else args.target)
            session = await peer.connect(args.target if is_id else None, alias)
            chat.attach(session)
            await session.wait_connected(30)
        else:
            out("* waiting for a peer")
        out("* type /help for commands")
        await chat.run()
    finally:
        await peer.close()
    return 0


def main(argv=None) -> None:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="  [%(name)s] %(message)s", stream=sys.stdout)
    try:
        sys.exit(asyncio.run(run(args)))
    except KeyboardInterrupt:
        sys.exit(130)
    except PinMismatchError as exc:
        out(f"\n!!! WARNING !!! {exc}\n")
        sys.exit(2)
    except (HandshakeError, P2PError, OSError, TimeoutError) as exc:
        out(f"! {exc or 'timed out'}")
        sys.exit(1)


if __name__ == "__main__":
    main()
