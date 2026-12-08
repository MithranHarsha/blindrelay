"""Small ack/retransmit layer: ordered, exactly-once delivery over any path."""

from __future__ import annotations

import struct
import time
from collections import deque

MAX_MESSAGE = 1100
WINDOW = 64
RECV_WINDOW = 1024

REL, ACK, UNRELIABLE = 1, 2, 3
_SEQ = struct.Struct("!BQ")


class Reliable:
    def __init__(self, send_datagram, deliver, rto: float = 0.3, rtt_getter=None):
        self._send = send_datagram  # returns False when there is no active path
        self._deliver = deliver
        self.rto = rto
        self._rtt_getter = rtt_getter
        self._next_seq = 0
        self._queue: deque = deque()
        self._inflight: dict[int, list] = {}  # seq -> [data, sent_at, attempts]
        self._expected = 0
        self._buffer: dict[int, bytes] = {}
        self.retransmits = 0

    def send(self, data: bytes) -> None:
        if len(data) > MAX_MESSAGE:
            raise ValueError(f"message longer than {MAX_MESSAGE} bytes")
        self._queue.append((self._next_seq, data))
        self._next_seq += 1
        self.pump()

    @property
    def unacked(self) -> int:
        return len(self._queue) + len(self._inflight)

    def current_rto(self) -> float:
        rtt = self._rtt_getter() if self._rtt_getter else None
        if rtt is None:
            return self.rto
        return max(0.15, min(2.0, rtt * 3.0))

    def pump(self) -> None:
        now = time.monotonic()
        while self._queue and len(self._inflight) < WINDOW:
            seq, data = self._queue.popleft()
            sent = self._send(_SEQ.pack(REL, seq) + data)
            self._inflight[seq] = [data, now if sent else 0.0, 0]

    def tick(self) -> None:
        now = time.monotonic()
        base_rto = self.current_rto()
        for seq, entry in self._inflight.items():
            data, sent_at, attempts = entry
            if sent_at == 0.0:
                if self._send(_SEQ.pack(REL, seq) + data):
                    entry[1] = now
            elif now - sent_at >= min(base_rto * (1 << min(attempts, 3)), 2.0):
                if self._send(_SEQ.pack(REL, seq) + data):
                    entry[1], entry[2] = now, attempts + 1
                    self.retransmits += 1
        self.pump()

    def on_path_change(self) -> None:
        for entry in self._inflight.values():
            entry[1], entry[2] = 0.0, 0
        self.tick()

    def on_datagram(self, payload: bytes) -> None:
        if not payload:
            return
        if payload[0] == UNRELIABLE:
            self._deliver(payload[1:])
            return
        if len(payload) < _SEQ.size:
            return
        kind, seq = _SEQ.unpack_from(payload)
        if kind == ACK:
            self._inflight.pop(seq, None)
            self.pump()
        elif kind == REL:
            if seq >= self._expected + RECV_WINDOW:
                return  # not acked, so it will be sent again
            self._send(_SEQ.pack(ACK, seq))
            if seq >= self._expected:
                self._buffer[seq] = payload[_SEQ.size:]
            while self._expected in self._buffer:
                self._deliver(self._buffer.pop(self._expected))
                self._expected += 1
