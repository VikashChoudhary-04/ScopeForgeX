
"""Coordinate authorized HTTP preparation and TCP execution.

This module connects the existing HTTP connection preparer to
the DNS-provenance-aware execution gateway.

The configured resolver may perform DNS I/O. TCP connections
are attempted only when execute() is explicitly called.

This coordinator does not implement HTTP requests, TLS, or
redirect execution. It is not a security sandbox.
"""

from dataclasses import dataclass

from scopeforgex.authorization import AuthorizationError
from scopeforgex.http_dns_provenance import HTTPDNSProvenance
from scopeforgex.http_preparation import HTTPConnectionPreparer
from scopeforgex.provenance_http_gateway import ProvenanceHTTPGateway


@dataclass(frozen=True, slots=True)
class HTTPExecutionCoordinator:
    """Prepare HTTP destinations and enforce DNS evidence at execution."""

    preparer: HTTPConnectionPreparer
    gateway: ProvenanceHTTPGateway

    def __post_init__(self) -> None:
        """Require matching preparation and execution policies."""
        if not isinstance(self.preparer, HTTPConnectionPreparer):
            raise TypeError(
                "preparer must be an HTTPConnectionPreparer"
            )

        if not isinstance(self.gateway, ProvenanceHTTPGateway):
            raise TypeError(
                "gateway must be a ProvenanceHTTPGateway"
            )

        execution_gateway = self.gateway.gateway

        if (
            self.preparer.authorization
            != execution_gateway.authorization
        ):
            raise AuthorizationError(
                "conflicting HTTP preparation and execution scopes"
            )

        if (
            self.preparer.port_policy
            != execution_gateway.port_policy
        ):
            raise AuthorizationError(
                "conflicting HTTP preparation and execution port policies"
            )

        if not self.preparer.authorization.acknowledged:
            raise AuthorizationError(
                "explicit authorization acknowledgement is required"
            )

    def prepare(
        self,
        url: str,
        address_index: int = 0,
    ) -> HTTPDNSProvenance:
        """Authorize the URL and obtain validated DNS evidence."""
        return self.preparer.prepare(
            url=url,
            address_index=address_index,
        )

    def execute(
        self,
        url: str,
        address_index: int = 0,
    ) -> HTTPDNSProvenance:
        """Prepare, revalidate, and delegate a pinned TCP connection.

        The URL is authorized before DNS resolution. The selected
        IP must appear in the fully authorized DNS evidence.

        The provenance gateway revalidates the evidence before
        delegating to the HTTP and TCP execution gateways.

        The underlying TCP transport currently connects and closes
        its socket without sending an HTTP request.
        """
        provenance = self.prepare(
            url=url,
            address_index=address_index,
        )

        self.gateway.connect(
            plan=provenance.plan,
            resolution=provenance.resolution,
        )

        return provenance
