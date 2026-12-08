"""Encrypted datagram format, per-direction keys, replay window and rekeying.

    header (34 bytes, authenticated as associated data)
      version u8 | type u8 | session_id 16 | path_id u32 | epoch u32 | packet_number u64
    followed by AEAD ciphertext + 16 byte tag
"""

from __future__ import annotations

import struct
import time
from collections import Counter
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from .errors import PacketError
from .keyschedule import SessionKeys, ratchet
from .replay import ReplayWindow

HEADER = struct.Struct("!BB16sIIQ")
TAG_LEN = 16
MAX_PAYLOAD = 1300
MAX_EPOCH_SKIP = 16
SUITE_AEADS = {1: AESGCM, 2: ChaCha20Poly1305}

DATA = 1
PROBE = 2
PROBE_ACK = 3
PATH_SWITCH = 4
PATH_SWITCH_ACK = 5
CANDIDATES_UPDATE = 6
KEY_UPDATE = 7
CLOSE = 8
TYPES = {DATA, PROBE, PROBE_ACK, PATH_SWITCH, PATH_SWITCH_ACK, CANDIDATES_UPDATE,
         KEY_UPDATE, CLOSE}
PATH_KEY_TYPES = {PROBE, PROBE_ACK}


@dataclass(frozen=True)
class Header:
    version: int
    type: int
    session_id: bytes
    path_id: int
    epoch: int
    number: int


def parse_header(data: bytes) -> Header:
    if len(data) < HEADER.size + TAG_LEN or len(data) > 2048:
        raise PacketError("malformed")
    header = Header(*HEADER.unpack_from(data))
    if header.type not in TYPES:
        raise PacketError("malformed")
    return header


def _nonce(number: int) -> bytes:
    return b"\x00\x00\x00\x00" + number.to_bytes(8, "big")


class SecureChannel:
    """Seal and open packets for one session.

    Packet numbers are session-wide (not per path), so a packet captured on one
    path is a duplicate on every other path.
    """

    def __init__(self, keys: SessionKeys, version: int, suite: int,
                 counters: Counter | None = None,
                 rekey_packets: int = 1 << 20, rekey_seconds: float = 600.0):
        self.session_id = keys.session_id
        self.version = version
        self._aead = SUITE_AEADS[suite]
        self.counters = counters if counters is not None else Counter()
        self.rekey_packets = rekey_packets
        self.rekey_seconds = rekey_seconds

        self._send_key = keys.send
        self._send = self._aead(keys.send)
        self.send_epoch = 0
        self._sent_in_epoch = 0
        self._epoch_started = time.monotonic()
        self.next_number = 0

        self.recv_epoch = 0
        self._recv_keys: dict[int, bytes] = {0: keys.recv}
        self._recv_aeads: dict[int, AESGCM | ChaCha20Poly1305] = {0: self._aead(keys.recv)}
        self._path_send = self._aead(keys.path_send)
        self._path_recv = self._aead(keys.path_recv)
        self.window = ReplayWindow()

    def seal(self, ptype: int, payload: bytes, path_id: int = 0) -> bytes:
        number = self.next_number
        if number >= (1 << 64) - 1:
            raise PacketError("packet_numbers_exhausted")
        self.next_number += 1
        self._sent_in_epoch += 1
        header = HEADER.pack(self.version, ptype, self.session_id, path_id,
                             self.send_epoch, number)
        aead = self._path_send if ptype in PATH_KEY_TYPES else self._send
        return header + aead.encrypt(_nonce(number), payload, header)

    def open(self, data: bytes) -> tuple[Header, bytes]:
        header = parse_header(data)
        if header.version != self.version:
            raise PacketError("bad_version")
        if header.session_id != self.session_id:
            raise PacketError("unknown_session")
        if not self.window.check(header.number):
            raise PacketError("replay")

        new_keys: dict[int, bytes] = {}
        if header.type in PATH_KEY_TYPES:
            aead = self._path_recv
        else:
            if header.epoch in self._recv_aeads:
                aead = self._recv_aeads[header.epoch]
            elif header.epoch in self._recv_keys:
                aead = self._aead(self._recv_keys[header.epoch])
                self._recv_aeads[header.epoch] = aead
            elif self.recv_epoch < header.epoch <= self.recv_epoch + MAX_EPOCH_SKIP:
                key = self._recv_keys[self.recv_epoch]
                for epoch in range(self.recv_epoch + 1, header.epoch + 1):
                    key = ratchet(key)
                    new_keys[epoch] = key
                aead = self._aead(key)
            else:
                raise PacketError("bad_epoch")

        try:
            payload = aead.decrypt(_nonce(header.number), data[HEADER.size:], data[:HEADER.size])
        except InvalidTag:
            raise PacketError("auth_failure") from None

        # State changes only after authentication succeeded.
        self.window.mark(header.number)
        if new_keys:
            self._recv_keys.update(new_keys)
            self._recv_aeads[header.epoch] = aead
            self.recv_epoch = header.epoch
            for epoch in [e for e in self._recv_keys if e < self.recv_epoch - 1]:
                del self._recv_keys[epoch]  # keep one old epoch for reordering
                self._recv_aeads.pop(epoch, None)
            self.counters["rekeys_received"] += 1
        return header, payload

    def rekey_due(self) -> bool:
        return (self._sent_in_epoch >= self.rekey_packets
                or (self._sent_in_epoch > 0
                    and time.monotonic() - self._epoch_started >= self.rekey_seconds))

    def rekey(self) -> bytes:
        """Return a KEY_UPDATE (sealed under the old key), then ratchet."""
        packet = self.seal(KEY_UPDATE, struct.pack("!I", self.send_epoch + 1))
        self._send_key = ratchet(self._send_key)
        self._send = self._aead(self._send_key)
        self.send_epoch += 1
        self._sent_in_epoch = 0
        self._epoch_started = time.monotonic()
        self.counters["rekeys_sent"] += 1
        return packet
