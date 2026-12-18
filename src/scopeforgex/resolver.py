
"""DNS resolution interface and authorization boundary.

This module defines a resolver contract and validates its results.
It does not provide a live DNS resolver or make network connections.
"""

from dataclasses import dataclass
from typing import Protocol

from scopeforgex.authorization import AssessmentAuthorization
from scopeforgex.dns_policy import AuthorizedResolution
from scopeforgex.hostname_policy import authorize_hostname_resolution


class DNSResolver(Protocol):
    """Contract for a DNS resolver supplying IP address literals."""

    def resolve(self, hostname: str) -> tuple[str, ...]:
        """Return all resolved IPv4 and IPv6 address literals."""
        ...


@dataclass(frozen=True, slots=True)
class AuthorizedResolver:
    """Resolve a hostname and validate its declared network scope."""

    resolver: DNSResolver
    authorization: AssessmentAuthorization

    def resolve_authorized(
        self,
        hostname: str,
    ) -> AuthorizedResolution:
        """Return only a fully authorized DNS resolution result."""
        if not isinstance(hostname, str):
            raise TypeError("hostname must be a string")

        if not isinstance(
            self.authorization,
            AssessmentAuthorization,
        ):
            raise TypeError(
                "authorization must be an AssessmentAuthorization"
            )

        if not self.authorization.acknowledged:
            from scopeforgex.authorization import AuthorizationError

            raise AuthorizationError(
                "explicit authorization acknowledgement is required"
            )

        if not self.authorization.permits(hostname):
            from scopeforgex.authorization import AuthorizationError

            raise AuthorizationError(
                "hostname is outside authorized scope"
            )

        resolved_addresses = self.resolver.resolve(hostname)

        return authorize_hostname_resolution(
            hostname=hostname,
            resolved_addresses=resolved_addresses,
            authorization=self.authorization,
        )
