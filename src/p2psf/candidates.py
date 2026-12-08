"""Candidate types, validation, priority and host address gathering."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass

from .errors import ParseError

HOST, SRFLX, PRFLX, RELAY = "host", "srflx", "prflx", "relay"
PRIORITY = {HOST: 300, SRFLX: 200, PRFLX: 190, RELAY: 100}
MAX_CANDIDATES = 16

Addr = tuple[str, int]


@dataclass(frozen=True)
class Candidate:
    type: str
    ip: str
    port: int

    @property
    def addr(self) -> Addr:
        return (self.ip, self.port)

    def to_dict(self) -> dict:
        return {"type": self.type, "ip": self.ip, "port": self.port}

    @classmethod
    def from_dict(cls, data: object) -> "Candidate":
        if not isinstance(data, dict) or set(data) != {"type", "ip", "port"}:
            raise ParseError("bad candidate")
        ctype, ip, port = data["type"], data["ip"], data["port"]
        if ctype not in (HOST, SRFLX, RELAY):
            raise ParseError("bad candidate type")
        if type(port) is not int or not 0 < port < 65536 or not isinstance(ip, str):
            raise ParseError("bad candidate address")
        try:
            parsed = ipaddress.IPv4Address(ip)
        except ValueError as exc:
            raise ParseError("bad candidate ip") from exc
        if parsed.is_multicast or parsed.is_unspecified or ip == "255.255.255.255":
            raise ParseError("disallowed candidate ip")
        return cls(ctype, str(parsed), port)


def parse_candidates(data: object) -> list[Candidate]:
    if not isinstance(data, list) or len(data) > MAX_CANDIDATES:
        raise ParseError("bad candidate list")
    return [Candidate.from_dict(item) for item in data]


def local_ipv4_addresses(probe_targets: list[str]) -> list[str]:
    """Source addresses the kernel would use to reach the given targets.

    A UDP ``connect`` sends nothing; it only selects a route.
    """
    found: list[str] = []
    for target in [*probe_targets, "192.0.2.1"]:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect((target, 9))
            ip = sock.getsockname()[0]
            if ip != "0.0.0.0" and ip not in found:
                found.append(ip)
        except OSError:
            pass
        finally:
            sock.close()
    return found
