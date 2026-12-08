"""All tunables in one place. Tests shrink the timers."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Config:
    # protocol offer
    versions: tuple[int, ...] = (1,)
    suites: tuple[int, ...] = (1, 2)  # higher id = more preferred
    # capabilities
    allow_direct: bool = True
    allow_relay: bool = True
    host_candidates: bool = True
    # handshake
    handshake_timeout: float = 15.0
    handshake_skew: float = 120.0
    replay_cache_ttl: float = 600.0
    handshake_rate: float = 5.0  # accepted msg1 per second (limits SAS grinding)
    handshake_burst: int = 20
    # path manager
    tick: float = 0.05
    probe_schedule: tuple[float, ...] = (0.0, 0.1, 0.3, 0.7, 1.5, 3.0, 4.5)
    direct_timeout: float = 5.0
    nomination_grace: float = 0.25  # wait this long for a better direct path
    keepalive_interval: float = 1.0
    probe_timeout: float = 1.0
    keepalive_max_missed: int = 3
    upgrade_interval: float = 20.0
    fresh_window: float = 5.0  # a path must have been validated this recently to switch
    switch_retry: float = 0.3
    switch_max_attempts: int = 10
    max_paths: int = 32
    amplification_factor: int = 3
    update_rate: float = 0.5  # accepted CANDIDATES_UPDATE per second
    update_burst: int = 5
    # rekey
    rekey_packets: int = 1 << 20
    rekey_seconds: float = 600.0
    # relay
    relay_refresh: float = 120.0
    # network change detection (0 disables)
    watch_interval: float = 2.0
