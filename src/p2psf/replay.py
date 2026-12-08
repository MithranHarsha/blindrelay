"""Sliding-window replay protection (as in IPsec/DTLS)."""

from __future__ import annotations

import time

WINDOW_SIZE = 1024


class ReplayWindow:
    def __init__(self, size: int = WINDOW_SIZE):
        self.size = size
        self.highest = -1
        self._bitmap = 0  # bit i set => packet (highest - i) was accepted

    def check(self, number: int) -> bool:
        """True if ``number`` is new and inside the window. Does not mutate."""
        if number > self.highest:
            return True
        offset = self.highest - number
        if offset >= self.size:
            return False
        return not (self._bitmap >> offset) & 1

    def mark(self, number: int) -> None:
        """Record an *authenticated* packet number."""
        if number > self.highest:
            shift = number - self.highest
            if shift >= self.size:
                self._bitmap = 1
            else:
                self._bitmap = ((self._bitmap << shift) | 1) & ((1 << self.size) - 1)
            self.highest = number
        else:
            self._bitmap |= 1 << (self.highest - number)


class SeenCache:
    """Remember values for ``ttl`` seconds (handshake nonces, allocation nonces)."""

    def __init__(self, ttl: float, max_entries: int = 100_000):
        self.ttl = ttl
        self.max_entries = max_entries
        self._seen: dict[bytes, float] = {}

    def add(self, value: bytes, now: float | None = None) -> bool:
        """Store ``value``; return False if it was already present (or full)."""
        now = time.monotonic() if now is None else now
        # Insertion order equals expiry order, so prune from the front.
        while self._seen:
            first = next(iter(self._seen))
            if self._seen[first] > now:
                break
            del self._seen[first]
        if value in self._seen or len(self._seen) >= self.max_entries:
            return False
        self._seen[value] = now + self.ttl
        return True
