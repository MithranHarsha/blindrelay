"""Path manager: probing, validation, authenticated switching, upgrade, migration.

A path is (local transport, remote address). Its states are

    candidate -> probing -> validated -> active <-> standby -> failed -> probing

The handshake initiator is the *controlling* side: only it sends PATH_SWITCH,
so the two peers can never pick conflicting paths. The controlled side still
validates every path itself and only follows a switch onto a path it has
validated. Controller keepalives need both directions to work, so the
controller sees any failure of the active path.

Nothing unauthenticated ever reaches this module.
"""

from __future__ import annotations

import json
import logging
import os
import struct
import time
from collections import deque
from enum import Enum

from . import transport as t
from .candidates import HOST, PRFLX, PRIORITY, RELAY, SRFLX, Addr, Candidate, parse_candidates
from .config import Config
from .errors import ParseError

log = logging.getLogger("p2psf.path")

PROBE_FORMAT = struct.Struct("!16sQ")
RANK = {HOST: 3, SRFLX: 2, PRFLX: 2, RELAY: 1}


class State(str, Enum):
    CANDIDATE = "candidate"
    PROBING = "probing"
    VALIDATED = "validated"
    ACTIVE = "active"
    STANDBY = "standby"
    FAILED = "failed"


HEALTHY = (State.VALIDATED, State.ACTIVE, State.STANDBY)


class Path:
    def __init__(self, transport, remote: Addr, path_id: int, ptype: str, trusted: bool):
        self.transport = transport
        self.remote = remote
        self.path_id = path_id
        self.type = ptype
        self.trusted = trusted  # listed in the peer's authenticated candidates
        self.state = State.CANDIDATE
        self.outstanding: dict[bytes, float] = {}  # my unanswered challenges (monotonic)
        self.outstanding_perf: dict[bytes, float] = {}  # high-res timestamps for RTT
        self.issued: deque = deque(maxlen=32)  # my recent challenges (sent_at, c)
        self.peer_challenge: bytes | None = None
        self.peer_challenge_at = 0.0
        self.validated_at = 0.0
        self.probe_started = 0.0
        self.probes_sent = 0
        self.last_probe = 0.0
        self.misses = 0
        self.rtt: float | None = None
        self.bytes_in = 0
        self.bytes_out = 0
        self.changed_at = time.monotonic()

    @property
    def validated(self) -> bool:
        return self.state in HEALTHY

    def set_state(self, state: State) -> None:
        if state != self.state:
            self.state = state
            self.changed_at = time.monotonic()

    def __str__(self) -> str:
        return f"{self.type}:{self.remote[0]}:{self.remote[1]}"


class PathManager:
    def __init__(self, session, config: Config, controlling: bool):
        self.session = session
        self.config = config
        self.controlling = controlling
        self.counters = session.counters
        self.paths: dict[tuple, Path] = {}
        self.active: Path | None = None
        self._last_active: Path | None = None
        self.history: list[dict] = []
        self.remote_candidates: list[Candidate] = []
        self.remote_caps = {"direct_ok": True, "relay_ok": True}
        self.transports: list = []
        self._started = time.monotonic()
        self._last_reprobe = self._started
        self._next_reason: str | None = None
        self._first_direct_at: float | None = None
        # PATH_SWITCH state
        self._switch_seq = 0
        self.last_peer_switch_seq = 0
        self._pending: dict | None = None
        self._need_resync = False
        self._update_seq = 0
        self._peer_update_seq = 0
        self._update_tokens = float(config.update_burst)
        self._update_refilled = time.monotonic()

    # --- setup ---------------------------------------------------------------

    def allowed(self, kind: str) -> bool:
        if kind == "relay":
            return self.config.allow_relay and self.remote_caps["relay_ok"]
        return self.config.allow_direct and self.remote_caps["direct_ok"]

    def configure(self, transports: list, candidates: list[Candidate],
                  caps: dict | None = None) -> None:
        """Set local transports and the peer's authenticated candidates."""
        if caps is not None:
            self.remote_caps = caps
        for old in self.transports:
            if old not in transports:
                self._drop_transport(old)
        self.transports = list(transports)
        self.remote_candidates = candidates
        listed = set()
        for transport in transports:
            if not self.allowed(transport.kind):
                continue
            for cand in candidates:
                if (cand.type == RELAY) != (transport.kind == "relay"):
                    continue
                if transport.kind == "relay":
                    transport.permit(cand.addr)
                key = (transport, cand.addr)
                listed.add(key)
                path = self.paths.get(key)
                if path is None and not self._make_room():
                    continue
                if path is None:
                    path = self._new_path(transport, cand.addr, cand.type, trusted=True)
                else:
                    path.type, path.trusted = cand.type, True
                if not path.validated:
                    self._start_probing(path)
        # Addresses the peer has retired are dead.
        for key, path in list(self.paths.items()):
            if path.trusted and key not in listed:
                path.trusted = False
                self._fail(path, "peer retired this address")

    def _make_room(self) -> bool:
        if len(self.paths) < self.config.max_paths:
            return True
        for key, path in list(self.paths.items()):
            if path.state == State.FAILED and path is not self.active:
                del self.paths[key]
                return True
        self.counters["path_limit"] += 1
        return False

    def _new_path(self, transport, remote: Addr, ptype: str, trusted: bool) -> Path:
        path_id = int.from_bytes(os.urandom(4), "big")
        path = self.paths[(transport, remote)] = Path(transport, remote, path_id, ptype, trusted)
        return path

    def _drop_transport(self, transport) -> None:
        for key, path in list(self.paths.items()):
            if path.transport is transport:
                if path is self.active:
                    self.active = None
                if self._pending and self._pending["path"] is path:
                    self._pending = None
                del self.paths[key]

    # --- sending -------------------------------------------------------------

    def send(self, path: Path, ptype: int, payload: bytes) -> bool:
        size = t.HEADER.size + len(payload) + t.TAG_LEN
        if (not path.validated and not path.trusted
                and path.bytes_out + size > self.config.amplification_factor * path.bytes_in):
            self.counters["amplification_limited"] += 1
            return False
        packet = self.session.channel.seal(ptype, payload, path.path_id)
        self.send_raw(path, packet)
        return True

    def send_raw(self, path: Path, packet: bytes) -> None:
        path.bytes_out += len(packet)
        self.counters["packets_sent"] += 1
        path.transport.sendto(packet, path.remote)

    def _probe(self, path: Path, now: float) -> None:
        challenge = os.urandom(16)
        path.probes_sent += 1
        path.last_probe = now
        if self.send(path, t.PROBE, PROBE_FORMAT.pack(challenge, path.probes_sent)):
            path.outstanding[challenge] = now
            path.outstanding_perf[challenge] = time.perf_counter()
            path.issued.append((now, challenge))

    def _start_probing(self, path: Path) -> None:
        path.set_state(State.PROBING)
        path.probe_started = time.monotonic()
        path.probes_sent = 0
        path.misses = 0
        path.outstanding.clear()
        path.outstanding_perf.clear()

    # --- receiving -----------------------------------------------------------

    def on_authenticated(self, transport, remote: Addr, size: int) -> Path | None:
        """Account an authenticated packet; a new source address gets validated,
        never switched to."""
        if not self.allowed(transport.kind) or transport not in self.transports:
            return None
        path = self.paths.get((transport, remote))
        if path is None:
            if len(self.paths) >= self.config.max_paths:
                self.counters["path_limit"] += 1
                return None
            ptype = RELAY if transport.kind == "relay" else PRFLX
            path = self._new_path(transport, remote, ptype, trusted=False)
            self.counters["new_address_seen"] += 1
            log.info("authenticated packet from new address %s: validating (not switching)", path)
            path.bytes_in += size
            self._start_probing(path)
            return path
        path.bytes_in += size
        return path

    def handle(self, path: Path, header: t.Header, payload: bytes) -> None:
        try:
            if header.type == t.PROBE:
                self._on_probe(path, payload)
            elif header.type == t.PROBE_ACK:
                self._on_probe_ack(path, payload)
            elif header.type == t.PATH_SWITCH:
                self._on_switch(path, header, payload)
            elif header.type == t.PATH_SWITCH_ACK:
                self._on_switch_ack(path, payload)
        except (ValueError, KeyError, TypeError, struct.error, RecursionError):
            self.counters["malformed"] += 1

    def _on_probe(self, path: Path, payload: bytes) -> None:
        challenge, counter = PROBE_FORMAT.unpack(payload)
        now = time.monotonic()
        path.peer_challenge, path.peer_challenge_at = challenge, now
        self.send(path, t.PROBE_ACK, PROBE_FORMAT.pack(challenge, counter))
        # Triggered check: validate the reverse direction right away.
        if path.state in (State.CANDIDATE, State.FAILED):
            self._start_probing(path)
        if path.state == State.PROBING and now - path.last_probe > self.config.tick:
            self._probe(path, now)

    def _on_probe_ack(self, path: Path, payload: bytes) -> None:
        challenge, _ = PROBE_FORMAT.unpack(payload)
        sent_at = path.outstanding.get(challenge)
        if sent_at is None:
            # Late, duplicate, or moved from another path.
            self.counters["probe_ack_unmatched"] += 1
            return
        now = time.monotonic()
        perf_sent = path.outstanding_perf.pop(challenge, None)
        sample = max(0.0, time.perf_counter() - perf_sent) if perf_sent is not None else now - sent_at
        path.rtt = sample if path.rtt is None else 0.8 * path.rtt + 0.2 * sample
        for key, value in list(path.outstanding.items()):
            if value <= sent_at:
                del path.outstanding[key]
                path.outstanding_perf.pop(key, None)
        path.validated_at = now
        path.misses = 0
        if not path.validated:
            if path is self.active:
                path.set_state(State.ACTIVE)
            else:
                path.set_state(State.STANDBY if self.active else State.VALIDATED)
            if path.type != RELAY and self._first_direct_at is None:
                self._first_direct_at = now
            log.info("path validated: %s (rtt %.1f ms)", path, sample * 1000)

    # --- switching -----------------------------------------------------------

    def _fresh(self, path: Path, now: float) -> bool:
        window = self.config.fresh_window
        return (path.validated and now - path.validated_at <= window
                and path.peer_challenge is not None and now - path.peer_challenge_at <= window)

    def _send_switch(self, now: float) -> None:
        pending = self._pending
        path = pending["path"]
        self._switch_seq += 1
        pending["seqs"].add(self._switch_seq)
        pending["attempts"] += 1
        pending["next_at"] = now + self.config.switch_retry
        self.send(path, t.PATH_SWITCH, json.dumps({
            "session_id": self.session.channel.session_id.hex(),
            "new_path_id": path.path_id,
            "reason": pending["reason"],
            "switch_seq": self._switch_seq,
            "challenge_echo": path.peer_challenge.hex(),
        }).encode())

    def _begin_switch(self, path: Path, reason: str, now: float) -> None:
        self._pending = {"path": path, "reason": reason, "seqs": set(), "attempts": 0,
                         "next_at": now}
        self._send_switch(now)

    def _on_switch(self, path: Path, header: t.Header, payload: bytes) -> None:
        msg = json.loads(payload)
        seq, reason = msg["switch_seq"], str(msg["reason"])[:200]
        if type(seq) is not int:
            raise ValueError("switch_seq")
        if self.controlling:
            self._reject("switch_unexpected", "PATH_SWITCH sent to the controlling side")
            return
        if (msg["session_id"] != self.session.channel.session_id.hex()
                or msg["new_path_id"] != header.path_id):
            self._reject("switch_mismatch", "PATH_SWITCH fields disagree with header")
            return
        if seq <= self.last_peer_switch_seq:
            self._reject("switch_replay_rejected",
                         f"PATH_SWITCH seq {seq} <= {self.last_peer_switch_seq}")
            return
        now = time.monotonic()
        echo = bytes.fromhex(msg["challenge_echo"])
        window = self.config.fresh_window
        if not any(c == echo and now - at <= window for at, c in path.issued):
            self._reject("switch_wrong_path", f"PATH_SWITCH not bound to {path}")
            return
        if not path.validated or now - path.validated_at > window:
            # Our own validation has not finished; the peer will retransmit.
            self.counters["switch_deferred"] += 1
            return
        self.last_peer_switch_seq = seq
        if self.active is not path:
            self._activate(path, reason, "peer", seq)
        self.send(path, t.PATH_SWITCH_ACK, json.dumps({"switch_seq": seq}).encode())

    def _on_switch_ack(self, path: Path, payload: bytes) -> None:
        seq = json.loads(payload)["switch_seq"]
        pending = self._pending
        if not pending or pending["path"] is not path or seq not in pending["seqs"]:
            return
        self._pending = None
        self._need_resync = False
        if self.active is not path:
            self._activate(path, pending["reason"], "local", seq)

    def _reject(self, counter: str, text: str) -> None:
        self.counters[counter] += 1
        log.warning("SECURITY: rejected: %s", text)

    def _activate(self, path: Path, reason: str, decided_by: str, seq: int) -> None:
        old = self.active or self._last_active
        self._last_active = path
        if old and old is not path and old.state == State.ACTIVE:
            old.set_state(State.STANDBY)
        path.set_state(State.ACTIVE)
        self.active = path
        self._next_reason = None
        self._last_reprobe = time.monotonic()
        entry = {"time": time.time(), "from": str(old) if old else None, "to": str(path),
                 "type": path.type, "reason": reason, "decided_by": decided_by, "seq": seq}
        if old and old.transport is not path.transport and entry["from"] == entry["to"]:
            entry["to"] += " (new local socket)"
        self.history.append(entry)
        del self.history[:-100]
        log.info("PATH SWITCH #%d [%s]: %s -> %s (reason: %s)", seq, decided_by,
                 entry["from"] or "none", entry["to"], reason)
        self.session.on_path_active()

    def _fail(self, path: Path, why: str) -> None:
        if path.state == State.FAILED:
            return
        was = path.state
        path.set_state(State.FAILED)
        path.outstanding.clear()
        path.outstanding_perf.clear()
        if self._pending and self._pending["path"] is path:
            self._pending = None
        if path is self.active:
            kind = "relay" if path.type == RELAY else "direct"
            if not (self._next_reason or "").endswith("network change"):
                self._next_reason = f"{kind} path failed: {why}"
            log.warning("active path %s failed: %s", path, why)
            if self.controlling:
                self.active = None
        elif was in HEALTHY:
            log.info("path %s failed: %s", path, why)

    # --- periodic work -------------------------------------------------------

    def tick(self) -> None:
        now = time.monotonic()
        config = self.config
        for key, path in list(self.paths.items()):
            if path.state == State.PROBING:
                elapsed = now - path.probe_started
                schedule = config.probe_schedule
                if path.probes_sent < len(schedule) and elapsed >= schedule[path.probes_sent]:
                    self._probe(path, now)
                elif elapsed >= config.direct_timeout:
                    self._fail(path, "connectivity checks timed out")
            elif path.state in HEALTHY:
                for challenge, sent_at in list(path.outstanding.items()):
                    if now - sent_at > config.probe_timeout:
                        del path.outstanding[challenge]
                        path.outstanding_perf.pop(challenge, None)
                        path.misses += 1
                if (path.misses >= config.keepalive_max_missed
                        and path is self.active and not self.controlling):
                    # Only the controller switches. Keep sending here until it does;
                    # dropping the path ourselves could strand us if loss is one-way.
                    self.counters["active_path_unanswered"] += 1
                    path.misses = 0
                elif path.misses >= config.keepalive_max_missed:
                    self._fail(path, f"{path.misses} consecutive authenticated keepalives "
                                     "unanswered")
                elif now - path.last_probe >= config.keepalive_interval:
                    self._probe(path, now)
            elif (path.state == State.FAILED and not path.trusted
                    and now - path.changed_at > 30):
                del self.paths[key]

        self._reprobe(now)
        if self.controlling:
            self._select(now)

    def _reprobe(self, now: float) -> None:
        """Without a direct path, keep trying; with no path at all, try harder."""
        interval = self.config.upgrade_interval
        if self.active is None:
            interval = min(interval, 2 * self.config.direct_timeout)
        if now - self._last_reprobe < interval:
            return
        self._last_reprobe = now
        for path in self.paths.values():
            # A direct path in use keeps the relay warm for fallback, and vice versa.
            if path.state == State.FAILED and path.trusted:
                if path.type == RELAY:
                    path.transport.permit(path.remote)
                self._start_probing(path)

    def _select(self, now: float) -> None:
        if self._pending:
            if now < self._pending["next_at"]:
                return
            if (self._pending["attempts"] < self.config.switch_max_attempts
                    and self._fresh(self._pending["path"], now)):
                self._send_switch(now)
                return
            self._fail(self._pending["path"], "peer did not acknowledge PATH_SWITCH")
            self._pending = None
            self._need_resync = True  # the peer may have moved: restate our choice

        usable = [p for p in self.paths.values() if self._fresh(p, now)]
        if not usable:
            return
        best = max(usable, key=lambda p: (PRIORITY[p.type], -(p.rtt or 0)))
        active = self.active

        if active is None:
            if best.type == RELAY and not self.history and self._direct_still_possible(now):
                return
            if self._wait_for_better(best, now):
                return
            reason = self._next_reason or (
                "relay fallback: direct connectivity checks failed" if best.type == RELAY
                else "initial path")
            self._begin_switch(best, reason, now)
        elif RANK[best.type] > RANK[active.type]:
            if not self._wait_for_better(best, now):
                self._begin_switch(best, self._next_reason or
                                   f"upgrade: validated {best.type} path is better than "
                                   f"{active.type}", now)
        elif self._need_resync and self._fresh(active, now):
            self._need_resync = False
            self._begin_switch(active, self._next_reason or "resynchronise active path", now)

    def _direct_still_possible(self, now: float) -> bool:
        return (now - self._started < self.config.direct_timeout
                and any(p.type != RELAY and p.state == State.PROBING
                        for p in self.paths.values()))

    def _wait_for_better(self, best: Path, now: float) -> bool:
        """Briefly prefer a host path that is still being checked."""
        if best.type in (HOST, RELAY) or self.history:
            return False
        host_pending = any(p.type == HOST and p.state == State.PROBING
                           for p in self.paths.values())
        return (host_pending and self._first_direct_at is not None
                and now - self._first_direct_at < self.config.nomination_grace)

    # --- candidates update / network change ---------------------------------

    def encode_candidates_update(self, candidates: list[Candidate],
                                 network_change: bool) -> bytes:
        self._update_seq += 1
        return json.dumps({"seq": self._update_seq, "network_change": network_change,
                           "candidates": [c.to_dict() for c in candidates]}).encode()

    def on_candidates_update(self, payload: bytes) -> None:
        try:
            msg = json.loads(payload)
            seq, changed = msg["seq"], msg["network_change"] is True
            candidates = parse_candidates(msg["candidates"])
            if type(seq) is not int:
                raise ValueError("seq")
        except (ValueError, KeyError, TypeError, ParseError, RecursionError):
            self.counters["malformed"] += 1
            return
        if seq <= self._peer_update_seq:
            self._reject("candidates_replay_rejected", f"CANDIDATES_UPDATE seq {seq} is old")
            return
        now = time.monotonic()
        self._update_tokens = min(
            self.config.update_burst,
            self._update_tokens + (now - self._update_refilled) * self.config.update_rate)
        self._update_refilled = now
        if self._update_tokens < 1:
            self._reject("candidates_rate_limited", "too many CANDIDATES_UPDATE messages")
            return
        self._update_tokens -= 1
        self._peer_update_seq = seq
        self.counters["candidates_updates"] += 1
        log.info("authenticated CANDIDATES_UPDATE #%d: %s", seq,
                 ", ".join(f"{c.type}:{c.ip}:{c.port}" for c in candidates))
        if changed:
            self._next_reason = "peer network change"
            self._need_resync = True
        self.configure(self.transports, candidates)

    def local_network_changed(self, transports: list) -> None:
        self._next_reason = "local network change"
        self._need_resync = True
        self._pending = None
        self._last_reprobe = time.monotonic()
        self.configure(transports, self.remote_candidates)

    def healthy_paths(self) -> list[Path]:
        return [p for p in self.paths.values() if p.validated]
