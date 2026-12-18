
"""Bounded system DNS resolution for authorized network workflows.

This adapter performs DNS resolution only. It does not authorize
hostnames, authorize returned IP addresses, or open TCP connections.

Callers must enforce hostname scope before invoking resolve(), and
validate every returned address before attempting any connection.

System DNS is not authenticated DNS provenance. DNS lookups may
involve external network traffic and disclose queried hostnames.
"""

import socket
from dataclasses import dataclass
from ipaddress import ip_address

from scopeforgex.authorization import AuthorizationError


@dataclass(frozen=True, slots=True)
class SystemDNSResolver:
    """Resolve IPv4 and IPv6 addresses with bounded result processing."""

    max_addresses: int = 32

    def __post_init__(self) -> None:
        """Validate the maximum accepted DNS answer count."""
        if type(self.max_addresses) is not int:
            raise TypeError("max_addresses must be an integer")

        if not 1 <= self.max_addresses <= 256:
            raise ValueError(
                "max_addresses must be between 1 and 256"
            )

    def resolve(self, hostname: str) -> tuple[str, ...]:
        """Resolve a hostname and return unique IP address literals.

        This method does not authorize the requested hostname or
        the resulting IP addresses. Those checks belong to the
        caller's authorization boundary.

        The result count is bounded, but the operating system's
        DNS lookup duration is not controlled by this class.
        """
        if not isinstance(hostname, str):
            raise TypeError("hostname must be a string")

        if (
            not hostname
            or hostname != hostname.strip()
            or not hostname.isascii()
            or any(character.isspace() for character in hostname)
            or any(ord(character) < 32 for character in hostname)
            or ord(hostname[-1]) == 127
        ):
            raise AuthorizationError(
                "invalid hostname for system DNS resolution"
            )

        try:
            results = socket.getaddrinfo(
                hostname,
                None,
                family=socket.AF_UNSPEC,
                type=socket.SOCK_STREAM,
                proto=socket.IPPROTO_TCP,
            )
        except (socket.gaierror, OSError) as exc:
            raise AuthorizationError(
                "system DNS resolution failed"
            ) from exc

        addresses: list[str] = []
        seen: set[str] = set()

        for family, _, _, _, sockaddr in results:
            if family not in (socket.AF_INET, socket.AF_INET6):
                continue

            address = sockaddr[0]

            if not isinstance(address, str):
                raise AuthorizationError(
                    "system DNS returned a non-string IP address"
                )

            try:
                parsed = ip_address(address)
            except ValueError as exc:
                raise AuthorizationError(
                    "system DNS returned an invalid IP address"
                ) from exc

            if (
                family == socket.AF_INET
                and parsed.version != 4
            ) or (
                family == socket.AF_INET6
                and parsed.version != 6
            ):
                raise AuthorizationError(
                    "system DNS returned an address-family mismatch"
                )

            canonical = str(parsed)

            if canonical in seen:
                continue

            if len(addresses) >= self.max_addresses:
                raise AuthorizationError(
                    "system DNS answer count exceeds configured limit"
                )

            seen.add(canonical)
            addresses.append(canonical)

        if not addresses:
            raise AuthorizationError(
                "system DNS returned no supported IP addresses"
            )

        return tuple(addresses)
