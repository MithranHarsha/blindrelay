"""HKDF-SHA256 key schedule and key ratchet."""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def transcript_init() -> bytes:
    return hashlib.sha256(b"p2psf v1 transcript").digest()


def transcript_add(current: bytes, data: bytes) -> bytes:
    """Hash chain: h' = SHA256(h || SHA256(data)); boundaries are unambiguous."""
    return hashlib.sha256(current + hashlib.sha256(data).digest()).digest()


def handshake_mac(dh: bytes, transcript: bytes, role: str) -> bytes:
    """Key-confirmation MAC that binds a signer's identity to the DH secret."""
    key = hkdf(dh, transcript, b"p2psf hs mac " + role.encode())
    return hmac.new(key, transcript, hashlib.sha256).digest()


@dataclass(frozen=True)
class SessionKeys:
    session_id: bytes
    send: bytes
    recv: bytes
    path_send: bytes
    path_recv: bytes


def derive_session_keys(dh: bytes, transcript: bytes, is_initiator: bool) -> SessionKeys:
    def expand(label: str, length: int = 32) -> bytes:
        return hkdf(dh, transcript, b"p2psf v1 " + label.encode(), length)

    i2r, r2i = expand("traffic i2r"), expand("traffic r2i")
    path_i2r, path_r2i = expand("path_key i2r"), expand("path_key r2i")
    session_id = expand("session id", 16)
    if is_initiator:
        return SessionKeys(session_id, i2r, r2i, path_i2r, path_r2i)
    return SessionKeys(session_id, r2i, i2r, path_r2i, path_i2r)


def ratchet(key: bytes) -> bytes:
    """One-way key update; old keys cannot be recovered from new ones."""
    return hkdf(key, b"", b"p2psf v1 key update")
