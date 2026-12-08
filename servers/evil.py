"""Adversarial behaviour for the signaling server, relay and on-path proxy.

For testing your own deployment: each flag mounts an attack that the peers
are expected to reject.
"""

from __future__ import annotations

import argparse
import logging
import os
import random

from p2psf import transport as t
from p2psf.config import Config
from p2psf.errors import P2PError
from p2psf.handshake import MSG1, MSG2, Responder, encode_message, split_message
from p2psf.identity import Identity

log = logging.getLogger("evil")

SIGNAL_FLAGS = ("tamper_candidates", "downgrade_version", "replay", "inject_switch",
                "mitm_keys", "lie_reflexive")
RELAY_FLAGS = ("flip_bits", "replay", "inject_switch", "redirect")
LIE_ADDRESS = "192.0.2.66"  # TEST-NET-1: unroutable
REDIRECT_ADDRESS = ("198.51.100.7", 4444)  # TEST-NET-2


def forged_packet(template: bytes, ptype: int) -> bytes:
    """A packet with a plausible header for the same session but no valid key."""
    version, _, session_id, path_id, epoch, number = t.HEADER.unpack_from(template)
    header = t.HEADER.pack(version, ptype, session_id, path_id, epoch, number + 100)
    return header + os.urandom(64)


def flip_random_bit(data: bytes, rng: random.Random) -> bytes:
    mutated = bytearray(data)
    index = rng.randrange(len(mutated))
    mutated[index] ^= 1 << rng.randrange(8)
    return bytes(mutated)


class SignalEvil:
    """Blobs are ``b"H" + handshake message`` or ``b"S" + sealed packet``."""

    def __init__(self, **flags):
        for name in SIGNAL_FLAGS:
            setattr(self, name, bool(flags.pop(name, False)))
        if flags:
            raise TypeError(f"unknown flags {flags}")
        self.attacks = 0
        self.captured: list[tuple[str, str, bytes]] = []
        self.identity = Identity.generate()  # the impersonator's own key

    @classmethod
    def from_args(cls, args) -> "SignalEvil | None":
        flags = {name: getattr(args, name) for name in SIGNAL_FLAGS}
        return cls(**flags) if any(flags.values()) else None

    def reflect(self, addr):
        if not self.lie_reflexive:
            return addr
        self._note("lying about reflexive address %s:%d" % addr)
        return (LIE_ADDRESS, addr[1])

    def route(self, sender: str, to: str, blob: bytes):
        """Return the list of (claimed_sender, destination, blob) to deliver."""
        self.captured.append((sender, to, blob))
        del self.captured[:-100]
        kind, body = blob[:1], blob[1:]
        if kind == b"H":
            if self.mitm_keys and body[:1] == bytes([MSG1]):
                forged = self._impersonate(to, body)
                if forged:
                    self._note("MITM: answering message 1 with attacker keys")
                    return [(to, sender, b"H" + forged)]
            body = self._rewrite_handshake(body)
        out = [(sender, to, kind + body)]
        if self.replay:
            self._note("replaying a signaling message")
            out.append((sender, to, kind + body))
        if self.inject_switch:
            template = body if kind == b"S" else t.HEADER.pack(
                1, t.DATA, os.urandom(16), 0, 0, 0)
            self._note("injecting forged PATH_SWITCH and CANDIDATES_UPDATE")
            out += [(sender, to, b"S" + forged_packet(template, ptype))
                    for ptype in (t.PATH_SWITCH, t.CANDIDATES_UPDATE)]
        return out

    def _rewrite_handshake(self, message: bytes) -> bytes:
        msg_type = message[:1]
        if msg_type not in (bytes([MSG1]), bytes([MSG2])):
            return message
        try:
            _, body, tail = split_message(message, msg_type[0])
        except P2PError:
            return message
        changed = False
        if self.tamper_candidates:
            body["candidates"] = [c for c in body["candidates"] if c["type"] == "relay"]
            self._note("stripping direct candidates")
            changed = True
        if self.downgrade_version:
            body["suites"] = [min(body["suites"])]
            body["versions"] = [min(body["versions"])]
            body["version"] = min(body["versions"])
            if "suite" in body:
                body["suite"] = body["suites"][0]
            self._note("rewriting version/suite lists")
            changed = True
        return encode_message(msg_type[0], body, tail) if changed else message

    def _impersonate(self, target: str, msg1: bytes) -> bytes | None:
        try:
            responder = Responder(self.identity, Config())
            self.identity.peer_id, own = target, self.identity.peer_id
            try:
                return responder.handle_msg1(msg1, [])
            finally:
                self.identity.peer_id = own
        except P2PError:
            return None

    def _note(self, text: str) -> None:
        self.attacks += 1
        log.warning("ATTACK: %s", text)


class RelayEvil:
    def __init__(self, flip_bits: float = 0.0, replay: bool = False,
                 inject_switch: bool = False, redirect: bool = False, seed: int | None = None):
        self.flip_bits, self.replay = float(flip_bits), replay
        self.inject_switch, self.redirect = inject_switch, redirect
        self.rng = random.Random(seed)
        self.captured: list[tuple[bytes, tuple]] = []
        self.attacks = 0

    @classmethod
    def from_args(cls, args) -> "RelayEvil | None":
        flags = {name: getattr(args, name) for name in RELAY_FLAGS}
        return cls(**flags) if any(flags.values()) else None

    def mutate(self, payload: bytes, source):
        """Return the list of (payload, claimed_source) to hand to the client."""
        out = []
        if self.redirect and self.rng.random() < 0.3:
            # Deliver first from a spoofed source so it wins the replay window.
            self._note("redirect: spoofing the source address")
            out.append((payload, REDIRECT_ADDRESS))
        if self.flip_bits and self.rng.random() < self.flip_bits:
            self._note("flipping a bit")
            out.append((flip_random_bit(payload, self.rng), source))
        else:
            out.append((payload, source))
        if self.replay and self.captured and self.rng.random() < 0.5:
            self._note("replaying a captured packet")
            out.append(self.rng.choice(self.captured))
        if self.inject_switch and len(payload) >= t.HEADER.size and self.rng.random() < 0.2:
            self._note("injecting forged PATH_SWITCH / CANDIDATES_UPDATE")
            out.append((forged_packet(payload, self.rng.choice(
                (t.PATH_SWITCH, t.CANDIDATES_UPDATE))), source))
        self.captured.append((payload, source))
        del self.captured[:-200]
        return out

    def _note(self, text: str) -> None:
        self.attacks += 1
        if self.attacks <= 20 or self.attacks % 100 == 0:
            log.warning("ATTACK #%d: %s", self.attacks, text)


def add_signal_flags(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("evil mode (attack testing)")
    for name in SIGNAL_FLAGS:
        group.add_argument("--" + name.replace("_", "-"), action="store_true")


def add_relay_flags(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("evil mode (attack testing)")
    group.add_argument("--flip-bits", type=float, nargs="?", const=0.2, default=0.0,
                       help="probability of corrupting each relayed packet")
    for name in ("replay", "inject_switch", "redirect"):
        group.add_argument("--" + name.replace("_", "-"), action="store_true")
