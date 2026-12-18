
"""Destination-pinned TCP transport.

This transport connects directly to the IP address supplied by a
ConnectionBinding. It never resolves the hostname itself.

The caller must first validate the hostname and all resolved IPs
against the declared assessment authorization.

No connections are initiated by importing this module or
constructing the transport.
"""

import socket
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address

from scopeforgex.connection_binding import ConnectionBinding


@dataclass(frozen=True, slots=True)
class PinnedTCPTransport:
    """TCP transport using an explicitly selected IP destination."""

    timeout: float = 5.0

    def __post_init__(self) -> None:
        """Validate the connection timeout."""
        if isinstance(self.timeout, bool) or not isinstance(
            self.timeout,
            (int, float),
        ):
            raise TypeError("timeout must be a positive number")

        if not 0 < self.timeout <= 60:
            raise ValueError("timeout must be between 0 and 60 seconds")

    def connect(self, binding: ConnectionBinding) -> None:
        """Connect directly to the selected IP and close the socket.

        This is a connectivity-only operation. It does not send
        application data or perform TLS negotiation.
        """
        if not isinstance(binding, ConnectionBinding):
            raise TypeError(
                "binding must be a ConnectionBinding"
            )

        if isinstance(binding.address, IPv4Address):
            family = socket.AF_INET
        elif isinstance(binding.address, IPv6Address):
            family = socket.AF_INET6
        else:
            raise TypeError("binding address must be an IP address")

        with socket.socket(
            family,
            socket.SOCK_STREAM,
        ) as connection:
            connection.settimeout(self.timeout)
            connection.connect(
                (str(binding.address), binding.port)
            )
