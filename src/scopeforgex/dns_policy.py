
"""DNS destination authorization policy.

This module validates supplied DNS resolution results against
explicitly authorized IP destinations.

It does not perform DNS lookups, connect to networks, or authorize
hostname-only scope automatically.
"""

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address

from scopeforgex.authorization import AuthorizationError
from scopeforgex.scope_guard import ScopeGuard

IPAddress = IPv4Address | IPv6Address


@dataclass(frozen=True, slots=True)
class AuthorizedResolution:
    """Validated hostname and its authorized IP addresses."""

    hostname: str
    addresses: tuple[IPAddress, ...]


def authorize_resolution(
    hostname: str,
    resolved_addresses: tuple[str, ...],
    guard: ScopeGuard,
) -> AuthorizedResolution:
    """Authorize every IP address in a supplied DNS result.

    Reject empty, malformed, duplicate, or unauthorized results.
    Every returned address must be inside declared IP scope.

    The caller must connect only to one of the validated addresses.
    The caller must not independently re-resolve the hostname.
    """
    if not isinstance(hostname, str):
        raise TypeError("hostname must be a string")

    if not hostname or hostname != hostname.strip():
        raise AuthorizationError(
            "hostname must be nonempty and trimmed"
        )

    if any(character.isspace() for character in hostname):
        raise AuthorizationError(
            "hostname cannot contain whitespace"
        )

    if not isinstance(resolved_addresses, tuple):
        raise TypeError("resolved_addresses must be a tuple")

    if not isinstance(guard, ScopeGuard):
        raise TypeError("guard must be a ScopeGuard")

    if not resolved_addresses:
        raise AuthorizationError(
            "DNS resolution returned no addresses"
        )

    authorized: list[IPAddress] = []
    seen: set[IPAddress] = set()

    for destination in resolved_addresses:
        if not isinstance(destination, str):
            raise AuthorizationError(
                "DNS result contains a non-string address"
            )

        try:
            address = ip_address(destination)
        except ValueError as exc:
            raise AuthorizationError(
                "DNS result contains an invalid IP address"
            ) from exc

        if address in seen:
            raise AuthorizationError(
                "DNS result contains duplicate IP addresses"
            )

        if not guard.permits_ip(destination):
            raise AuthorizationError(
                "DNS result contains an out-of-scope IP address"
            )

        seen.add(address)
        authorized.append(address)

    return AuthorizedResolution(
        hostname=hostname.lower(),
        addresses=tuple(authorized),
    )
