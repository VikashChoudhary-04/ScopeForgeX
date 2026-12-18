
"""Explicit TCP destination-port authorization policy.

This module defines an immutable allowlist of TCP destination ports.
It performs no network I/O.

The policy is separate from hostname and IP authorization. Future
execution gateways must enforce both before opening connections.
"""

from dataclasses import dataclass

from scopeforgex.authorization import AuthorizationError


@dataclass(frozen=True, slots=True)
class TCPPortPolicy:
    """An explicit allowlist of authorized TCP destination ports."""

    allowed_ports: tuple[int, ...]

    def __post_init__(self) -> None:
        """Validate and reject unsafe port policy declarations."""
        if not isinstance(self.allowed_ports, tuple):
            raise TypeError("allowed_ports must be a tuple")

        if not self.allowed_ports:
            raise AuthorizationError(
                "TCP port authorization requires at least one port"
            )

        if len(self.allowed_ports) > 65535:
            raise AuthorizationError(
                "TCP port authorization exceeds the maximum size"
            )

        seen: set[int] = set()

        for port in self.allowed_ports:
            if type(port) is not int:
                raise TypeError(
                    "authorized TCP ports must be integers"
                )

            if not 1 <= port <= 65535:
                raise ValueError(
                    "authorized TCP ports must be between 1 and 65535"
                )

            if port in seen:
                raise AuthorizationError(
                    "duplicate authorized TCP port"
                )

            seen.add(port)

    def permits(self, port: int) -> bool:
        """Return whether a TCP destination port is authorized."""
        if type(port) is not int:
            return False

        return port in self.allowed_ports

    def require(self, port: int) -> None:
        """Reject a TCP destination port outside the allowlist."""
        if not self.permits(port):
            raise AuthorizationError(
                "TCP destination port is outside authorized scope"
            )
