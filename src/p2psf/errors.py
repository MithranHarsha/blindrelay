"""Exception types. Parsers raise only these, so callers can fail closed."""


class P2PError(Exception):
    """Base class."""


class ParseError(P2PError):
    """Malformed input from the network."""


class HandshakeError(P2PError):
    """Handshake rejected. ``reason`` is a stable short code used for counters."""

    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


class PinMismatchError(HandshakeError):
    def __init__(self, detail: str):
        super().__init__("pin_mismatch", detail)


class PacketError(P2PError):
    """Datagram rejected. ``reason`` is a stable short code used for counters."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason
