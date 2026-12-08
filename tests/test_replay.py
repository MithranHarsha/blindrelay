"""Sliding window and nonce cache."""

import random

from p2psf.replay import ReplayWindow, SeenCache


def test_window_basic():
    window = ReplayWindow()
    for number in (0, 5, 3):
        assert window.check(number)
        window.mark(number)
        assert not window.check(number)
    assert window.check(4)


def test_window_rejects_too_old():
    window = ReplayWindow()
    window.mark(5000)
    assert not window.check(5000 - 1024)
    assert window.check(5000 - 1023)
    window.mark(100_000)  # a jump larger than the window
    assert not window.check(5000)


def test_window_matches_reference_model():
    rng = random.Random(1)
    window, seen, highest = ReplayWindow(), set(), -1
    for _ in range(20_000):
        number = max(0, highest + rng.randint(-1500, 40))
        expected = number > highest or (highest - number < 1024 and number not in seen)
        assert window.check(number) is expected
        if expected:
            window.mark(number)
            seen.add(number)
            highest = max(highest, number)


def test_seen_cache_expires():
    cache = SeenCache(ttl=10)
    assert cache.add(b"a", now=0)
    assert not cache.add(b"a", now=9)
    assert cache.add(b"a", now=11)
