
"""Authorized connection destination binding.

This module converts a validated DNS result into an explicit
connection destination. It performs no network I/O.

Network clients must connect to the selected IP directly without
independently resolving the hostname again.
"""

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address

from scopeforgex.authorization import AuthorizationError
from scopeforgex.dns_policy import AuthorizedResolution

IPAddress = IPv4Address | IPv6Address


@dataclass(frozen=True, slots=True)
class ConnectionBinding:
    """A hostname paired with one previously authorized IP."""

    hostname: str
    address: IPAddress
    port: int

    def __post_init__(self) -> None:
        """Validate the connection destination representation."""
        if not isinstance(self.hostname, str):
            raise TypeError("hostname must be a string")

        if not self.hostname:
            raise AuthorizationError("hostname cannot be empty")

        if not isinstance(
            self.address,
            (IPv4Address, IPv6Address),
        ):
            raise TypeError("address must be an IP address")

        if type(self.port) is not int:
            raise TypeError("port must be an integer")

        if not 1 <= self.port <= 65535:
            raise ValueError("port must be between 1 and 65535")


def bind_authorized_connection(
    resolution: AuthorizedResolution,
    port: int,
    address_index: int = 0,
) -> ConnectionBinding:
    """Select a previously authorized IP for a connection.

    The returned binding does not establish a network connection.
    It must be consumed by a client that pins the actual destination
    to the selected address.
    """
    if not isinstance(resolution, AuthorizedResolution):
        raise TypeError(
            "resolution must be an AuthorizedResolution"
        )

    if type(address_index) is not int:
        raise TypeError("address_index must be an integer")

    if not resolution.addresses:
        raise AuthorizationError(
            "authorized resolution contains no addresses"
        )

    if not 0 <= address_index < len(resolution.addresses):
        raise IndexError("address_index is outside resolved addresses")

    return ConnectionBinding(
        hostname=resolution.hostname,
        address=resolution.addresses[address_index],
        port=port,
    )
