"""Long-term Ed25519 identities, peer IDs, TOFU pin store and SAS formatting."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .errors import P2PError, PinMismatchError

PEER_ID_LEN = 26


def peer_id_for(public_key: bytes) -> str:
    """base32(SHA-256(public key)), lowercase, 26 characters (130 bits)."""
    digest = hashlib.sha256(public_key).digest()
    return base64.b32encode(digest).decode().lower()[:PEER_ID_LEN]


def verify_signature(public_key: bytes, signature: bytes, message: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


class Identity:
    def __init__(self, private_key: Ed25519PrivateKey):
        self._private = private_key
        self.public_bytes = private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.peer_id = peer_id_for(self.public_bytes)

    @classmethod
    def generate(cls) -> "Identity":
        return cls(Ed25519PrivateKey.generate())

    def sign(self, message: bytes) -> bytes:
        return self._private.sign(message)

    def save(self, path: Path) -> None:
        """Write the private key with mode 0600. Never overwrites an existing key."""
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = self._private.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(raw.hex() + "\n")

    @classmethod
    def load(cls, path: Path) -> "Identity":
        path = Path(path)
        if os.name == "posix" and stat.S_IMODE(path.stat().st_mode) & 0o077:
            raise P2PError(f"identity file {path} is readable by others; run: chmod 600 {path}")
        try:
            raw = bytes.fromhex(path.read_text().strip())
            return cls(Ed25519PrivateKey.from_private_bytes(raw))
        except ValueError as exc:
            raise P2PError(f"identity file {path} is corrupt") from exc

    @classmethod
    def load_or_create(cls, path: Path) -> "Identity":
        path = Path(path)
        if path.exists():
            return cls.load(path)
        identity = cls.generate()
        identity.save(path)
        return identity


class KnownPeers:
    """Trust-on-first-use store: alias -> pinned identity key.

    The alias is a local nickname (or the peer ID itself). Once an alias is
    pinned, a different key under that alias is a hard failure.
    """

    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path else None
        self._peers: dict[str, dict] = {}
        if self.path and self.path.exists():
            try:
                data = json.loads(self.path.read_text())
                if not isinstance(data, dict):
                    raise ValueError("not an object")
                self._peers = data
            except ValueError as exc:
                # Failing open here would silently discard every pin.
                raise P2PError(f"pin store {self.path} is corrupt; refusing to continue") from exc

    def get(self, alias: str) -> dict | None:
        return self._peers.get(alias)

    def check_and_pin(self, alias: str, public_key: bytes) -> str:
        """Return ``"new"`` or ``"match"``; raise PinMismatchError otherwise."""
        entry = self._peers.get(alias)
        if entry is None:
            self._peers[alias] = {
                "public_key": public_key.hex(),
                "peer_id": peer_id_for(public_key),
                "first_seen": int(time.time()),
                "verified": False,
            }
            self._save()
            return "new"
        if entry.get("public_key") != public_key.hex():
            raise PinMismatchError(
                f"IDENTITY KEY FOR '{alias}' HAS CHANGED. pinned={entry.get('peer_id')} "
                f"presented={peer_id_for(public_key)}. Possible impersonation; connection refused."
            )
        return "match"

    def mark_verified(self, alias: str) -> bool:
        if alias not in self._peers:
            return False
        self._peers[alias]["verified"] = True
        self._save()
        return True

    def list_all(self) -> dict[str, dict]:
        return {alias: dict(entry) for alias, entry in self._peers.items()}

    def remove(self, alias: str) -> bool:
        if alias not in self._peers:
            return False
        del self._peers[alias]
        self._save()
        return True

    def _save(self) -> None:
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._peers, indent=2))
        os.replace(tmp, self.path)


def sas_from_digest(digest: bytes) -> str:
    """Six-digit short authentication string, shown as ``123 456``."""
    number = int.from_bytes(digest[:8], "big") % 1_000_000
    text = f"{number:06d}"
    return f"{text[:3]} {text[3:]}"
