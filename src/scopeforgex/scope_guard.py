
"""Execution-time IP destination scope checks.

This module validates proposed IP destinations against declared
authorization. It does not perform DNS resolution or network I/O.
"""

from dataclasses import dataclass
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    ip_address,
    ip_network,
)

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)


IPAddress = IPv4Address | IPv6Address
IPNetwork = IPv4Network | IPv6Network


@dataclass(frozen=True, slots=True)
class ScopeGuard:
    """Check concrete IP destinations against authorized IP scope."""

    authorization: AssessmentAuthorization

    def __post_init__(self) -> None:
        """Require an acknowledged authorization declaration."""
        if not isinstance(
            self.authorization,
            AssessmentAuthorization,
        ):
            raise TypeError(
                "authorization must be an AssessmentAuthorization"
            )

        if not self.authorization.acknowledged:
            raise AuthorizationError(
                "explicit authorization acknowledgement is required"
            )

    def permits_ip(self, destination: str) -> bool:
        """Return whether a concrete IP is explicitly authorized."""
        if not isinstance(destination, str):
            return False

        try:
            address = ip_address(destination)
        except ValueError:
            return False

        for target in self.authorization.allowed_targets:
            try:
                allowed_address = ip_address(target)
            except ValueError:
                allowed_address = None

            if allowed_address is not None:
                if address == allowed_address:
                    return True
                continue

            try:
                allowed_network = ip_network(
                    target,
                    strict=True,
                )
            except ValueError:
                continue

            if isinstance(address, IPv4Address):
                if isinstance(allowed_network, IPv4Network):
                    if address in allowed_network:
                        return True

            elif isinstance(address, IPv6Address):
                if isinstance(allowed_network, IPv6Network):
                    if address in allowed_network:
                        return True

        return False

    def require_ip(self, destination: str) -> IPAddress:
        """Return an authorized IP or reject the destination."""
        if not self.permits_ip(destination):
            raise AuthorizationError(
                "network destination is outside authorized IP scope"
            )

        return ip_address(destination)
