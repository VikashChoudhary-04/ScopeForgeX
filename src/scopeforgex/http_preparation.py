
"""Prepare authorized HTTP connections with DNS evidence.

This module combines URL authorization, DNS resolution,
resolved-IP authorization, IP pinning, and provenance validation.

The supplied resolver may perform DNS I/O. Preparation never
opens TCP connections or sends HTTP requests.

A prepared connection is not an unforgeable authorization token.
Execution-time authorization remains mandatory.
"""

from dataclasses import dataclass

from scopeforgex.authorization import AssessmentAuthorization
from scopeforgex.connection_binding import bind_authorized_connection
from scopeforgex.http_connection_plan import HTTPConnectionPlan
from scopeforgex.http_dns_provenance import (
    HTTPDNSProvenance,
    validate_http_dns_provenance,
)
from scopeforgex.http_url_policy import authorize_http_url
from scopeforgex.port_policy import TCPPortPolicy
from scopeforgex.resolver import AuthorizedResolver, DNSResolver


@dataclass(frozen=True, slots=True)
class HTTPConnectionPreparer:
    """Prepare HTTP connections under explicit network authorization."""

    authorization: AssessmentAuthorization
    port_policy: TCPPortPolicy
    resolver: DNSResolver

    def __post_init__(self) -> None:
        """Validate dependencies without performing DNS resolution."""
        if not isinstance(
            self.authorization,
            AssessmentAuthorization,
        ):
            raise TypeError(
                "authorization must be an AssessmentAuthorization"
            )

        if not isinstance(self.port_policy, TCPPortPolicy):
            raise TypeError(
                "port_policy must be a TCPPortPolicy"
            )

        if not hasattr(self.resolver, "resolve") or not callable(
            self.resolver.resolve
        ):
            raise TypeError(
                "resolver must provide a callable resolve method"
            )

    def prepare(
        self,
        url: str,
        address_index: int = 0,
    ) -> HTTPDNSProvenance:
        """Authorize a URL, resolve once, and validate its pinned IP.

        The URL and destination port are checked before DNS.
        All returned IP addresses must be authorized.
        The selected IP must belong to that DNS resolution.
        """
        destination = authorize_http_url(
            url,
            self.authorization,
            self.port_policy,
        )

        if type(address_index) is not int:
            raise TypeError(
                "address_index must be an integer"
            )

        resolution = AuthorizedResolver(
            resolver=self.resolver,
            authorization=self.authorization,
        ).resolve_authorized(destination.hostname)

        binding = bind_authorized_connection(
            resolution=resolution,
            port=destination.port,
            address_index=address_index,
        )

        plan = HTTPConnectionPlan(
            destination=destination,
            binding=binding,
        )

        return validate_http_dns_provenance(
            plan=plan,
            resolution=resolution,
            authorization=self.authorization,
            port_policy=self.port_policy,
        )
