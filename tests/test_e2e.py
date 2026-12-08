"""The real command line programs as separate processes, and the demo script."""

import asyncio
import os
import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
ENV = {**os.environ, "PYTHONPATH": os.pathsep.join([str(ROOT / "src"), str(ROOT)]),
       "PYTHONUNBUFFERED": "1"}
NETNS = str(ROOT / "scripts" / "netns_setup.sh")


class Proc:
    def __init__(self, name):
        self.name, self.output = name, ""

    async def start(self, *args, netns=None):
        command = [sys.executable, "-m", *args]
        if netns:
            command = ["ip", "netns", "exec", netns, *command]
        self.process = await asyncio.create_subprocess_exec(
            *command, env=ENV, stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        self._reader = asyncio.create_task(self._read())
        return self

    async def _read(self):
        while line := await self.process.stdout.readline():
            self.output += line.decode(errors="replace")

    def type(self, line):
        self.process.stdin.write(line.encode() + b"\n")

    async def expect(self, pattern, timeout=30.0, after=0):
        deadline = asyncio.get_running_loop().time() + timeout
        while not (match := re.compile(pattern).search(self.output, after)):
            if asyncio.get_running_loop().time() > deadline:
                raise AssertionError(f"{self.name}: no {pattern!r} in:\n{self.output[-4000:]}")
            await asyncio.sleep(0.05)
        return match

    async def stop(self):
        if self.process.returncode is None:
            self.process.kill()
            await self.process.wait()
        await self._reader


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


async def run_chat(tmp_path, procs, host, bind, ns=(None, None, None)):
    """Start servers and two CLI peers; return (alice, bob)."""
    signal_port, relay_port = free_port(), free_port()
    pub, ns_a, ns_b = ns

    async def start(name, *args, netns=None):
        proc = await Proc(name).start(*args, netns=netns)
        procs.append(proc)
        return proc

    signal = await start("signal", "servers.signal_server", "--host", host,
                         "--port", str(signal_port), netns=pub)
    relay = await start("relay", "servers.relay_server", "--host", host,
                        "--port", str(relay_port), netns=pub)
    await signal.expect("signaling")
    await relay.expect("relay on")
    network = ["--signal", f"{host}:{signal_port}", "--relay", f"{host}:{relay_port}",
               "--bind", bind, "--upgrade-interval", "2"]
    bob = await start("bob", "p2psf.cli", "listen", "--home", str(tmp_path / "bob"),
                      "--downloads", str(tmp_path / "inbox"), *network, netns=ns_b)
    bob_id = (await bob.expect(r"my peer ID: (\w{26})")).group(1)
    await bob.expect("waiting for a peer")
    alice = await start("alice", "p2psf.cli", "connect", bob_id, "--alias", "bob",
                        "--home", str(tmp_path / "alice"), *network, netns=ns_a)
    sas = (await alice.expect(r"SAS: (\d{3} \d{3})")).group(1)
    assert (await bob.expect(r"SAS: (\d{3} \d{3})")).group(1) == sas
    return alice, bob


async def wait_path(proc, kind, timeout=30.0):
    await proc.expect(rf"PATH SWITCH #\d+ .*-> {kind}:", timeout, after=wait_path.seen.get(proc, 0))
    wait_path.seen[proc] = len(proc.output)


wait_path.seen = {}


async def test_cli_chat_file_and_status(tmp_path):
    procs = []
    try:
        alice, bob = await run_chat(tmp_path, procs, "127.0.0.1", "127.0.0.1")
        await wait_path(alice, "host")
        await wait_path(bob, "host")
        alice.type("hello bob")
        await bob.expect("<peer> hello bob")
        payload = os.urandom(300_000)
        (tmp_path / "blob.bin").write_bytes(payload)
        alice.type(f"/send {tmp_path / 'blob.bin'}")
        await bob.expect("file saved to")
        assert (tmp_path / "inbox" / "blob.bin").read_bytes() == payload

        alice.type("/block-direct")
        bob.type("/block-direct")
        await wait_path(alice, "relay")
        bob.type("over the relay")
        await alice.expect("<peer> over the relay")
        alice.type("/unblock-direct")
        bob.type("/unblock-direct")
        await wait_path(alice, "host")

        alice.type("/rekey")
        alice.type("/rebind")
        await alice.expect("rebound")
        await wait_path(alice, "host")
        alice.type("after rebind")
        await bob.expect("<peer> after rebind")
        alice.type("/status")
        await alice.expect(r"replays=\d+")
        await alice.expect("switch history")
        alice.type("/quit")
        await asyncio.wait_for(alice.process.wait(), 15)
        assert alice.process.returncode == 0
        assert (tmp_path / "alice" / "known_peers.json").exists()
    finally:
        for proc in procs:
            await proc.stop()


def test_demo_script():
    result = subprocess.run([sys.executable, str(ROOT / "scripts" / "demo.py")], env=ENV,
                            capture_output=True, text=True, timeout=120)
    text = result.stdout
    assert result.returncode == 0, text[-3000:] + result.stderr[-3000:]
    for needle in ("-> relay:", "upgrade", "dropped packet (replay)", "plaintext visible: False",
                   "delivered again: False", "handshake aborted: identity_mismatch",
                   "session id unchanged: True", "demo complete"):
        assert needle in text, needle
    assert "ATTACK SUCCEEDED" not in text


def test_received_file_names_cannot_escape(tmp_path):
    from p2psf.cli import FileReceiver, clean

    receiver = FileReceiver(tmp_path / "inbox")
    receiver.start(b'{"name": "../../.ssh/authorized_keys", "size": 1}')
    receiver.chunk(b"x")
    receiver.end()
    assert [p.name for p in (tmp_path / "inbox").iterdir()] == ["authorized_keys"]
    assert clean("hi\x1b[2Jthere") == "hi?[2Jthere"


# --- network namespaces (Linux, root) ----------------------------------------

netns_available = (sys.platform == "linux" and os.geteuid() == 0
                   and shutil.which("ip") and shutil.which("iptables"))


@pytest.fixture
def netns():
    subprocess.run(["bash", NETNS, "up"], check=True, capture_output=True)
    yield lambda command: subprocess.run(["bash", NETNS, command], check=True)
    subprocess.run(["bash", NETNS, "down"], check=False)


@pytest.mark.skipif(not netns_available, reason="needs Linux, root, ip and iptables")
async def test_netns_hole_punch_fallback_upgrade_and_migration(tmp_path, netns):
    procs = []
    try:
        alice, bob = await run_chat(tmp_path, procs, "203.0.113.1", "0.0.0.0",
                                    ns=("p2p-pub", "p2p-a", "p2p-b"))
        direct = "(srflx|prflx)"  # private host addresses are unreachable across NATs
        await wait_path(alice, direct)
        await wait_path(bob, direct)
        alice.type("through two NATs")
        await bob.expect("<peer> through two NATs")

        netns("block")
        await wait_path(alice, "relay", 40)
        alice.type("relayed")
        await bob.expect("<peer> relayed")
        netns("unblock")
        await wait_path(alice, direct, 60)

        alice.type("/rebind")
        await alice.expect("rebound")
        await wait_path(alice, direct, 60)
        alice.type("migrated")
        await bob.expect("<peer> migrated")
    finally:
        for proc in procs:
            await proc.stop()


@pytest.mark.skipif(not netns_available, reason="needs Linux, root, ip and iptables")
async def test_netns_symmetric_nat_falls_back_to_relay(tmp_path, netns):
    netns("symmetric")
    procs = []
    try:
        alice, bob = await run_chat(tmp_path, procs, "203.0.113.1", "0.0.0.0",
                                    ns=("p2p-pub", "p2p-a", "p2p-b"))
        await wait_path(alice, "relay", 40)
        alice.type("symmetric NAT")
        await bob.expect("<peer> symmetric NAT")
    finally:
        for proc in procs:
            await proc.stop()
