"""Three-message mutually authenticated handshake (SIGMA style).

    I -> R  msg1: versions, suites, e_i, nonce, ts, candidates, caps, target, commit
    R -> I  msg2: choice, e_r, nonce, ts, candidates, caps, id_r, sas_nonce_r | sig_r | mac_r
    I -> R  msg3: id_i, sas_nonce_i                                          | sig_i | mac_i

Signatures cover a SHA-256 chain over every handshake byte so far, so any
change to any offered value breaks authentication. The MAC (keyed from the
X25519 secret) prevents an attacker from re-signing a transcript under their
own identity for a session whose keys they do not hold.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import struct
import time
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from .candidates import Candidate, parse_candidates
from .config import Config
from .errors import HandshakeError, ParseError
from .identity import Identity, peer_id_for, sas_from_digest, verify_signature
from .keyschedule import (
    SessionKeys,
    derive_session_keys,
    handshake_mac,
    transcript_add,
    transcript_init,
)
from .replay import SeenCache

MSG1, MSG2, MSG3 = 1, 2, 3
MAX_MESSAGE = 8192
SIG_LEN, MAC_LEN = 64, 32
SIG_CONTEXT_R = b"p2psf v1 responder signature"
SIG_CONTEXT_I = b"p2psf v1 initiator signature"
MAX_PENDING = 64

MSG1_FIELDS = {"version", "versions", "suites", "eph", "nonce", "ts", "candidates", "caps",
               "target", "commit"}
MSG2_FIELDS = {"ref", "version", "versions", "suite", "suites", "eph", "nonce", "ts",
               "candidates", "caps", "identity", "sas_nonce"}
MSG3_FIELDS = {"ref", "identity", "sas_nonce"}


@dataclass
class HandshakeResult:
    keys: SessionKeys
    sas: str
    peer_public_key: bytes
    peer_id: str
    version: int
    suite: int
    remote_candidates: list[Candidate]
    remote_caps: dict[str, bool]
    is_initiator: bool


# --- encoding ---------------------------------------------------------------

def encode_message(msg_type: int, body: dict, tail: bytes = b"") -> bytes:
    raw = json.dumps(body, separators=(",", ":")).encode()
    return struct.pack("!BH", msg_type, len(raw)) + raw + tail


def split_message(data: bytes, expected_type: int) -> tuple[bytes, dict, bytes]:
    """Return (header+body bytes, parsed body, trailing sig+mac)."""
    tail_len = 0 if expected_type == MSG1 else SIG_LEN + MAC_LEN
    if not 3 <= len(data) <= MAX_MESSAGE:
        raise HandshakeError("malformed", "bad length")
    msg_type, length = struct.unpack_from("!BH", data)
    if msg_type != expected_type or 3 + length + tail_len != len(data):
        raise HandshakeError("malformed", "bad framing")
    try:
        body = json.loads(data[3 : 3 + length].decode())
    except (ValueError, RecursionError) as exc:
        raise HandshakeError("malformed", "bad json") from exc
    fields = {MSG1: MSG1_FIELDS, MSG2: MSG2_FIELDS, MSG3: MSG3_FIELDS}[expected_type]
    if not isinstance(body, dict) or set(body) != fields:
        raise HandshakeError("malformed", "unexpected fields")
    return data[: 3 + length], body, data[3 + length :]


def message_type(data: bytes) -> int:
    return data[0] if data else 0


def _hex(body: dict, key: str, length: int) -> bytes:
    value = body[key]
    if not isinstance(value, str) or len(value) != 2 * length:
        raise HandshakeError("malformed", key)
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise HandshakeError("malformed", key) from exc


def _int_list(body: dict, key: str) -> list[int]:
    value = body[key]
    if (not isinstance(value, list) or not 0 < len(value) <= 16
            or any(type(v) is not int or not 0 < v < 256 for v in value)):
        raise HandshakeError("malformed", key)
    return value


def _caps(body: dict) -> dict[str, bool]:
    value = body["caps"]
    if (not isinstance(value, dict) or set(value) != {"direct_ok", "relay_ok"}
            or any(type(v) is not bool for v in value.values())):
        raise HandshakeError("malformed", "caps")
    return value


def _candidates(body: dict) -> list[Candidate]:
    try:
        return parse_candidates(body["candidates"])
    except ParseError as exc:
        raise HandshakeError("malformed", str(exc)) from exc


def _check_time(body: dict, skew: float, now: float) -> None:
    ts = body["ts"]
    if type(ts) is not int:
        raise HandshakeError("malformed", "ts")
    if abs(now - ts) > skew:
        raise HandshakeError("stale_timestamp", "timestamp outside allowed window")


def _new_ephemeral() -> tuple[X25519PrivateKey, bytes]:
    private = X25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return private, public


def _exchange(private: X25519PrivateKey, public: bytes) -> bytes:
    try:
        return private.exchange(X25519PublicKey.from_public_bytes(public))
    except ValueError as exc:  # low-order point
        raise HandshakeError("bad_ephemeral") from exc


def _commitment(sas_nonce: bytes, identity: bytes) -> bytes:
    return hashlib.sha256(b"p2psf sas commit" + sas_nonce + identity).digest()


def _sas(transcript2: bytes, sas_nonce_i: bytes, identity_i: bytes) -> str:
    return sas_from_digest(
        hashlib.sha256(b"p2psf sas" + transcript2 + sas_nonce_i + identity_i).digest()
    )


def _caps_for(config: Config) -> dict[str, bool]:
    return {"direct_ok": config.allow_direct, "relay_ok": config.allow_relay}


# --- initiator --------------------------------------------------------------

class Initiator:
    def __init__(self, identity: Identity, target_peer_id: str, candidates: list[Candidate],
                 config: Config, now=time.time):
        self.identity = identity
        self.target = target_peer_id
        self.config = config
        self._now = now
        self._eph, eph_public = _new_ephemeral()
        self._sas_nonce = os.urandom(32)
        self._done = False
        self.msg1 = encode_message(MSG1, {
            "version": max(config.versions),
            "versions": list(config.versions),
            "suites": list(config.suites),
            "eph": eph_public.hex(),
            "nonce": os.urandom(32).hex(),
            "ts": int(now()),
            "candidates": [c.to_dict() for c in candidates],
            "caps": _caps_for(config),
            "target": target_peer_id,
            "commit": _commitment(self._sas_nonce, identity.public_bytes).hex(),
        })
        self.ref = hashlib.sha256(self.msg1).hexdigest()

    def handle_msg2(self, data: bytes) -> tuple[bytes, HandshakeResult]:
        if self._done:
            raise HandshakeError("unexpected_message", "handshake already finished")
        signed_part, body, tail = split_message(data, MSG2)
        signature, mac = tail[:SIG_LEN], tail[SIG_LEN:]

        versions, suites = _int_list(body, "versions"), _int_list(body, "suites")
        common_versions = set(self.config.versions) & set(versions)
        common_suites = set(self.config.suites) & set(suites)
        if not common_versions or not common_suites:
            raise HandshakeError("no_common_parameters")
        if body["version"] != max(common_versions) or body["suite"] != max(common_suites):
            raise HandshakeError("downgrade_detected",
                                 "responder did not choose the best mutual version/suite")
        # Diagnostic only; the signature below is what actually enforces this.
        if body["ref"] != self.ref:
            raise HandshakeError("transcript_mismatch",
                                 "responder saw a different message 1 (tampering or downgrade)")
        _check_time(body, self.config.handshake_skew, self._now())

        identity_r = _hex(body, "identity", 32)
        eph_r = _hex(body, "eph", 32)
        _hex(body, "nonce", 32)
        _hex(body, "sas_nonce", 32)
        caps = _caps(body)
        candidates = _candidates(body)

        th1 = transcript_add(transcript_init(), self.msg1)
        th_body = transcript_add(th1, signed_part)
        if not verify_signature(identity_r, signature, SIG_CONTEXT_R + th_body):
            raise HandshakeError("bad_signature", "message 2 signature invalid")
        dh = _exchange(self._eph, eph_r)
        if not hmac.compare_digest(mac, handshake_mac(dh, th_body, "r")):
            raise HandshakeError("bad_mac", "message 2 key confirmation failed")
        if peer_id_for(identity_r) != self.target:
            raise HandshakeError("identity_mismatch",
                                 f"expected {self.target}, got {peer_id_for(identity_r)}")

        th2 = transcript_add(th1, data)
        body3 = encode_message(MSG3, {
            "ref": self.ref,
            "identity": self.identity.public_bytes.hex(),
            "sas_nonce": self._sas_nonce.hex(),
        })
        th_body3 = transcript_add(th2, body3)
        msg3 = (body3 + self.identity.sign(SIG_CONTEXT_I + th_body3)
                + handshake_mac(dh, th_body3, "i"))
        th3 = transcript_add(th2, msg3)
        self._done = True
        result = HandshakeResult(
            keys=derive_session_keys(dh, th3, is_initiator=True),
            sas=_sas(th2, self._sas_nonce, self.identity.public_bytes),
            peer_public_key=identity_r,
            peer_id=peer_id_for(identity_r),
            version=body["version"],
            suite=body["suite"],
            remote_candidates=candidates,
            remote_caps=caps,
            is_initiator=True,
        )
        return msg3, result


# --- responder --------------------------------------------------------------

@dataclass
class _Pending:
    th2: bytes
    dh: bytes
    commit: bytes
    version: int
    suite: int
    candidates: list[Candidate]
    caps: dict[str, bool]
    expires: float


class Responder:
    """Handles many concurrent handshakes; owns the msg1 replay cache."""

    def __init__(self, identity: Identity, config: Config, now=time.time):
        self.identity = identity
        self.config = config
        self._now = now
        self._seen = SeenCache(config.replay_cache_ttl)
        self._pending: dict[str, _Pending] = {}
        self._tokens = float(config.handshake_burst)
        self._last_refill = time.monotonic()

    def _take_token(self) -> bool:
        now = time.monotonic()
        self._tokens = min(self.config.handshake_burst,
                           self._tokens + (now - self._last_refill) * self.config.handshake_rate)
        self._last_refill = now
        if self._tokens < 1:
            return False
        self._tokens -= 1
        return True

    def handle_msg1(self, data: bytes, candidates: list[Candidate]) -> bytes:
        _, body, _ = split_message(data, MSG1)
        versions, suites = _int_list(body, "versions"), _int_list(body, "suites")
        if body["version"] != max(versions):
            raise HandshakeError("downgrade_detected", "offer does not lead with best version")
        if body["target"] != self.identity.peer_id:
            raise HandshakeError("wrong_target")
        _check_time(body, self.config.handshake_skew, self._now())
        eph_i = _hex(body, "eph", 32)
        nonce_i = _hex(body, "nonce", 32)
        commit = _hex(body, "commit", 32)
        caps = _caps(body)
        remote_candidates = _candidates(body)
        common_versions = set(self.config.versions) & set(versions)
        common_suites = set(self.config.suites) & set(suites)
        if not common_versions or not common_suites:
            raise HandshakeError("no_common_parameters")
        if not self._take_token():
            raise HandshakeError("rate_limited")
        if not self._seen.add(nonce_i):
            raise HandshakeError("replayed_msg1")

        eph, eph_public = _new_ephemeral()
        dh = _exchange(eph, eph_i)
        body2 = encode_message(MSG2, {
            "ref": hashlib.sha256(data).hexdigest(),
            "version": max(common_versions),
            "versions": list(self.config.versions),
            "suite": max(common_suites),
            "suites": list(self.config.suites),
            "eph": eph_public.hex(),
            "nonce": os.urandom(32).hex(),
            "ts": int(self._now()),
            "candidates": [c.to_dict() for c in candidates],
            "caps": _caps_for(self.config),
            "identity": self.identity.public_bytes.hex(),
            "sas_nonce": os.urandom(32).hex(),
        })
        th1 = transcript_add(transcript_init(), data)
        th_body = transcript_add(th1, body2)
        msg2 = (body2 + self.identity.sign(SIG_CONTEXT_R + th_body)
                + handshake_mac(dh, th_body, "r"))

        now = time.monotonic()
        for ref in [r for r, p in self._pending.items() if p.expires < now]:
            del self._pending[ref]
        while len(self._pending) >= MAX_PENDING:
            del self._pending[next(iter(self._pending))]
        self._pending[hashlib.sha256(data).hexdigest()] = _Pending(
            transcript_add(th1, msg2), dh, commit, max(common_versions), max(common_suites),
            remote_candidates, caps, now + self.config.handshake_timeout,
        )
        return msg2

    def handle_msg3(self, data: bytes) -> HandshakeResult:
        signed_part, body, tail = split_message(data, MSG3)
        signature, mac = tail[:SIG_LEN], tail[SIG_LEN:]
        ref = body["ref"]
        pending = self._pending.get(ref) if isinstance(ref, str) else None
        if pending is None or pending.expires < time.monotonic():
            raise HandshakeError("unexpected_message", "no pending handshake (replayed msg3?)")
        identity_i = _hex(body, "identity", 32)
        sas_nonce = _hex(body, "sas_nonce", 32)
        th_body = transcript_add(pending.th2, signed_part)
        if not verify_signature(identity_i, signature, SIG_CONTEXT_I + th_body):
            raise HandshakeError("bad_signature", "message 3 signature invalid")
        if not hmac.compare_digest(mac, handshake_mac(pending.dh, th_body, "i")):
            raise HandshakeError("bad_mac", "message 3 key confirmation failed")
        if not hmac.compare_digest(_commitment(sas_nonce, identity_i), pending.commit):
            raise HandshakeError("bad_commitment")
        # Only a fully authenticated msg3 consumes the pending state.
        del self._pending[ref]
        th3 = transcript_add(pending.th2, data)
        return HandshakeResult(
            keys=derive_session_keys(pending.dh, th3, is_initiator=False),
            sas=_sas(pending.th2, sas_nonce, identity_i),
            peer_public_key=identity_i,
            peer_id=peer_id_for(identity_i),
            version=pending.version,
            suite=pending.suite,
            remote_candidates=pending.candidates,
            remote_caps=pending.caps,
            is_initiator=False,
        )
